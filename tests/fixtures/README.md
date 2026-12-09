# Synthetic test data — NOT actual security scans

These hand-authored fixtures establish adapter parser expectations only. They do
not prove tool/version compatibility, detection accuracy, or any real target's
state. Real versioned lab captures must be added at the relevant stage, sanitized
and identified separately. Do not seed the application database with these files.

`execution_cases.json` covers lifecycle/result cases independently of a scanner.
`nmap_success.xml`, `nmap_partial.xml` and `nmap_failure.txt` are representative
synthetic success/incomplete/error inputs for the future stage-4 adapter.
