import dns.exception
import dns.resolver


def has_token(domain: str, token: str) -> bool:
    # the note we're looking for
    expected = f"railcheck-verify={token}"

    try:
        # ask DNS for all the TXT records
        records = dns.resolver.resolve(domain, "TXT")
    except dns.exception.DNSException:
        # couldn't check, so not verified
        return False

    for record in records:
        # a record can come in pieces, so join them into one text
        text = b"".join(record.strings).decode("utf-8", errors="ignore")
        if text == expected:
            return True

    return False


# only runs when you run this file directly
if __name__ == "__main__":
    print(has_token("google.com", "abc123"))