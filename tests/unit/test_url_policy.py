from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from fetchseal.errors import (
    InvalidURLError,
    UnsafeHostError,
    UnsafeIPAddressError,
    UnsafePortError,
    UnsafeRedirectError,
    UnsafeSchemeError,
)
from fetchseal.policy import CustomPolicy, PolicyDecision, StrictPolicy
from fetchseal.url import normalize_url, redact_url


@pytest.mark.parametrize(
    "value",
    [
        "file:///etc/passwd",
        "//example.com/x",
        "http://user@example.com",
        "http://example.com\\@evil.test/",
        "http://%65xample.com/",
        "http://[fe80::1%25eth0]/",
        "http://2130706433/",
        "http://0177.0.0.1/",
        "http://0x7f.0.0.1/",
        "http:///missing",
        "http://example.com/%zz",
        "http://example.com/\r\nHost:evil",
        "https://example.com/\ud800",
        "https://example.com/?x=\ud800",
        "https://exa mple.com/",
    ],
)
def test_rejects_ambiguous_or_unsafe_urls(value: str) -> None:
    with pytest.raises((InvalidURLError, UnsafeHostError, UnsafeSchemeError)):
        normalize_url(value)


def test_normalizes_idna_case_ports_percent_and_fragment() -> None:
    result = normalize_url("HTTPS://BÜCHER.Example.:443/a%2fb?q=%aa#ignored")
    assert result.host == "xn--bcher-kva.example"
    assert result.normalized == "https://xn--bcher-kva.example/a%2Fb?q=%AA"
    assert result.path_and_query == "/a%2Fb?q=%AA"
    assert result.origin == ("https", "xn--bcher-kva.example", 443)
    ipv6 = normalize_url("http://[2001:4860:4860::8888]/")
    assert ipv6.host == "2001:4860:4860::8888"


@pytest.mark.parametrize("host", ["faß.de", "straße.de", "a\u200cb.example"])
def test_rejects_lossy_idna2003_domain_mappings(host: str) -> None:
    with pytest.raises(UnsafeHostError, match="lossy IDNA"):
        normalize_url(f"https://{host}/")
    with pytest.raises(ValueError, match="allowed domain"):
        CustomPolicy(allowed_domains=(host,))


@pytest.mark.parametrize(
    "value",
    [
        "",
        None,
        "https://example.com/" + "a" * 8_200,
        "https://example.com/" + "\U0001f600" * 700,
        "http://example.com:invalid/",
        "http://[::1",
        "http://./",
        "http://-bad.example/",
        "http://" + ".".join(["a" * 63] * 4) + "/",
        "http://\ud800.example/",
    ],
)
def test_additional_url_boundary_failures(value) -> None:
    with pytest.raises((InvalidURLError, UnsafeHostError)):
        normalize_url(value)


def test_redacts_all_query_values_without_changing_queryless_urls() -> None:
    value = redact_url("https://example.com/x?token=secret&view=full&api_key=hidden#frag")
    assert value == "https://example.com/x"
    assert all(secret not in value for secret in ("secret", "full", "hidden"))
    assert redact_url("https://example.com/x") == "https://example.com/x"
    assert redact_url("http://[::1") == "<redacted-invalid-url>"


def test_redaction_preserves_query_keys_and_hides_ambiguous_values() -> None:
    value = redact_url("/x?next=/private?a=1;token=secret&flag&empty=#fragment")
    assert value == "/x?next=REDACTED&flag=REDACTED&empty=REDACTED"
    assert "private" not in value and "secret" not in value


def test_redaction_never_expands_exported_url_metadata() -> None:
    value = "https://example.com/x?" + "&" * 4_000
    redacted = redact_url(value)

    assert redacted == "https://example.com/x"
    assert len(redacted) <= len(value)


@given(st.text(alphabet=st.characters(min_codepoint=0, max_codepoint=31), min_size=1, max_size=8))
def test_control_characters_never_parse(control: str) -> None:
    with pytest.raises(InvalidURLError):
        normalize_url(f"https://example.com/{control}")


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "192.0.2.1",
        "224.0.0.1",
        "::",
        "::1",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
        "2002:0a00:0001::",
        "2001::1",
        "2001:20::1",
        "fec0::1",
        "4000::1",
        "e000::1",
    ],
)
def test_strict_policy_denies_non_public_and_transition_addresses(address: str) -> None:
    allowed, _ = StrictPolicy().classify_ip(address)
    assert not allowed


@pytest.mark.parametrize("address", ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"])
def test_strict_policy_accepts_global_addresses(address: str) -> None:
    allowed, reason = StrictPolicy().classify_ip(address)
    assert allowed
    assert "public" in reason or "global" in reason


@pytest.mark.parametrize(
    "address",
    [
        "168.63.129.16",
        "::ffff:a83f:8110",
        "64:ff9b::a83f:8110",
    ],
)
def test_strict_policy_denies_azure_wireserver_address_variants(address: str) -> None:
    allowed, _ = StrictPolicy().classify_ip(address)
    assert not allowed


@pytest.mark.parametrize(
    "addresses",
    [
        ("168.63.129.16",),
        ("1.1.1.1", "168.63.129.16"),
    ],
)
def test_azure_wireserver_dns_answers_fail_closed(addresses: tuple[str, ...]) -> None:
    with pytest.raises(UnsafeIPAddressError, match="denied address"):
        StrictPolicy().validate_addresses(addresses)


def test_mixed_dns_answers_fail_closed() -> None:
    with pytest.raises(UnsafeIPAddressError):
        StrictPolicy().validate_addresses(("1.1.1.1", "127.0.0.1"))
    with pytest.raises(UnsafeIPAddressError):
        StrictPolicy().validate_addresses(())


def test_address_selection_is_deterministic() -> None:
    selected, decisions = StrictPolicy().validate_addresses(("8.8.8.8", "1.1.1.1"))
    assert selected == "1.1.1.1"
    assert all(item.allowed for item in decisions)


def test_host_and_port_allowlists() -> None:
    policy = CustomPolicy(allowed_domains=("Example.COM.",), allowed_ports=(8443, 8443))
    assert policy.allowed_domains == ("example.com",)
    assert policy.allowed_ports == (8443,)
    assert policy.validate_url(normalize_url("https://docs.example.com:8443/"))
    with pytest.raises(UnsafeHostError):
        policy.validate_url(normalize_url("https://example.net/"))
    with pytest.raises(UnsafePortError):
        policy.validate_url(normalize_url("https://example.com:9443/"))


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com:80/",
        "http://example.com:443/",
        "https://example.com:0/",
    ],
)
def test_only_scheme_specific_default_port_is_implicit(url: str) -> None:
    with pytest.raises(UnsafePortError):
        StrictPolicy().validate_url(normalize_url(url))


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"allowed_domains": ("example.com:8443",)}, "hostname only"),
        ({"allowed_domains": (7,)}, "non-empty strings"),
        ({"allowed_ports": (True,)}, "between 1 and 65535"),
        ({"allowed_ports": (0,)}, "between 1 and 65535"),
    ],
)
def test_policy_configuration_is_validated(kwargs: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        StrictPolicy(**kwargs)


def test_public_transition_embeddings_and_invalid_addresses() -> None:
    policy = StrictPolicy()
    assert policy.classify_ip("::ffff:1.1.1.1")[0]
    assert policy.classify_ip("64:ff9b::101:101")[0]
    assert not policy.classify_ip("not-an-ip")[0]
    assert not policy.classify_ip("2001:10::1")[0]


def test_redirect_can_forbid_cross_origin() -> None:
    policy = StrictPolicy(allow_cross_origin_redirects=False)
    with pytest.raises(UnsafeRedirectError, match="cross-origin"):
        policy.validate_redirect(
            normalize_url("https://example.com/a"),
            normalize_url("https://other.example/b"),
        )


def test_ip_literal_passes_url_phase_then_address_phase_denies() -> None:
    assert StrictPolicy().validate_url(normalize_url("http://127.0.0.1/"))
    assert StrictPolicy().validate_url(normalize_url("http://[::1]/"))


def test_policy_decision_rejects_non_boolean_allowed_value() -> None:
    with pytest.raises(ValueError, match="boolean"):
        PolicyDecision.from_dict({"allowed": "yes", "subject": "x", "reason": "x"})
    with pytest.raises(ValueError, match="fields"):
        PolicyDecision.from_dict({"allowed": True, "subject": "x", "reason": "x", "extra": "x"})
    with pytest.raises(ValueError, match="strings"):
        PolicyDecision.from_dict({"allowed": True, "subject": 1, "reason": "x"})


@pytest.mark.parametrize("host", ["localhost", "a.localhost", "printer.local", "intranet"])
def test_local_names_are_denied(host: str) -> None:
    with pytest.raises(UnsafeHostError):
        StrictPolicy().validate_url(normalize_url(f"http://{host}/"))
