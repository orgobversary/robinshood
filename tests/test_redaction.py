from robinshood.core.redaction import redact, redact_data


def test_redacts_proxy_credentials_headers_query_and_encoded_values():
    message = (
        "proxy socks5://user:proxy-pass@localhost:9050\n"
        "Authorization: Bearer other-secret\n"
        "https://example.com/?HIBP_API_KEY=key-secret&keep=value\n"
        "provider echoed secret%2Fvalue"
    )
    cleaned = redact(message, ("secret/value",))
    for secret in ("proxy-pass", "other-secret", "key-secret", "secret%2Fvalue"):
        assert secret not in cleaned
    assert "keep=value" in cleaned
    assert redact_data({"nested": [{"Set-Cookie": "secret"}]}) == {
        "nested": [{"Set-Cookie": "REDACTED"}]
    }
