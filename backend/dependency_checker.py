import httpx

def check_package(name: str, version: str):
    # Sends a message to "https://api.osv.dev/v1/query", and waits for response 
    response = httpx.post(
        # address
        "https://api.osv.dev/v1/query",
        # message sent, were sending the specific package, where it's from and its version
        json={"package": {"name": name, "ecosystem": "PyPI"}, "version": version},
        # wait for 10 seconds, not forever
        timeout=10,
    )
    # if the website responds with an error, we show it here 
    response.raise_for_status() 

    # convert reply from text into Python data we can work withe
    data = response.json()
    # list of vulnerabilities ("problems")
    vulns = data.get("vulns", [])
    ids = []

    for v in vulns:
        ids.append(v["id"])

    return ids

def check_file(path: str):
    results = {}
    # opens the file and closes when done
    # a file is really just numbers (bytes), an encoding is the rulebook for turning those numbers into characters
    # utf-8 is the most common one
    with open(path, encoding="utf-8-sig") as file:
        # iterate through the file one line at a time until u find: name, version number
        for line in file:
            # each line is checked for a comment and everythign before the comment is taken, then stripped
            line = line.split("#")[0].strip()
            # if there is no == in line then we move on to the next line
            if "==" not in line:
                continue
            # the 1 indicates how many times it should be cut
            name, version = line.split("==", 1)
            # remove any extra in brackets
            name = name.split("[")[0].strip()
            # f: its like String.format in java, similair to printf() but no printing
            label = f"{name} {version}"
            ids = check_package(name, version.strip())
            results[label] = ids
    return results
print(check_file("requirements.txt"))