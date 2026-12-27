"""A small VCE-T that runs, to show the checks of `ovc_verify` in use. Read the modules in this order.

1. `vce_t`      what a VCE-T does with a call: check it, tell the operator, report back
2. `logo`       how the logo is fetched, and checked against what was signed
3. `operator`   how the name gets to the operator of the phone that is called
4. `operator_with_logos`  the same for an operator that takes logos
5. `trust`      how the trust registry and the list of revoked certificates are kept up to date
6. `web`        the API that a VCE-O calls, and who is calling it

It is a demonstration. It keeps everything in memory, so it forgets its calls when it stops, and it runs as one process.
"""
