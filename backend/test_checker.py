from dependency_checker import check_package

results = check_package("jinja2", "2.4.1")

# make a lookup: id -> fix versions
fixes = {}
for r in results:
    fixes[r["id"]] = r["fixed_in"]

assert fixes["GHSA-462w-v97r-4m45"] == ["2.10.1"]
print("PASS")