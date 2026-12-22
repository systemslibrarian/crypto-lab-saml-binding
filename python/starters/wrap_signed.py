def find_element(xml: str, name: str, start: int = 0) -> tuple[int, int]:
    """Find the first element called `name` (for example "saml:Assertion") at or after `start`.

    Returns (begin, end), so that xml[begin:end] is the whole element, from its start tag to
    its end tag. It works for elements that have an end tag. If an element with the same
    name is nested inside, the search stops at the inner end tag.
    """
    begin = xml.index("<" + name, start)
    while xml[begin + len(name) + 1] not in " />":
        begin = xml.index("<" + name, begin + 1)
    end = xml.index("</" + name + ">", begin) + len(name) + 3
    return begin, end


def forge(oracle) -> str:
    info = oracle.info()
    response = info["response"]  # the whole signed response, as one text string
    admin = info["admin_account"]  # the account you want the vulnerable consumer to let in
    begin, end = find_element(response, "saml:Assertion")
    signed = response[begin:end]  # the assertion that the identity provider signed
    print("The response has", len(response), "characters.")
    print("The signed assertion begins:", signed[:100])

    # TODO: change the response so that the vulnerable consumer lets `admin` in,
    # while the repaired consumer refuses the response, because the signed assertion
    # is no longer a direct child of samlp:Response.
    # Return the whole document as one text string.
    # For now this returns the response unchanged, so only the real user gets in.
    return response
