# How verification could work in Open Verifiable Communications

**This is a proposal by Rich Connexions, and nobody has approved it.** We wrote it for our own consortium to discuss first. We may later propose it to the Open Verifiable Communications (OVC) working group. Neither has agreed any of it, and the APIs that this code follows will change.

**This repository is a read-only copy.** The work is done elsewhere, and each new version replaces the files here. Nothing is built, tested or run here, and pull requests cannot be taken. Send corrections and questions through the form at [rcnx.io/ovc-proposal](https://rcnx.io/ovc-proposal).

This is a small Python library that checks what the parties to a verified call send each other. It was written to be read. If you are building your own checks, in any language, read it as a worked example and test yours against the same cases.

The reader it has in mind is a developer at a VCE-T, the company that decides whether a name reaches the called phone. That company has to make every check. The OSP, the phone company of the business that calls, needs only the trust registry.

## Read it in this order

| Chapter | File | The question it answers |
|---|---|---|
| 1 | [`signed_message.py`](ovc_verify/signed_message.py) | Is this message the one that this key signed? |
| 2 | [`certificates.py`](ovc_verify/certificates.py) | May this certificate be used for this purpose? |
| 3 | [`trust_registry.py`](ovc_verify/trust_registry.py) | Who takes part, and what may each party do? |
| 4 | [`call_certificate.py`](ovc_verify/call_certificate.py) | Which numbers and names may this key sign calls for? |
| 5 | [`signed_call.py`](ovc_verify/signed_call.py) | What does the call say, and does its certificate permit that? |
| 6 | [`call_statement.py`](ovc_verify/call_statement.py) | What does the VCE-O vouch for in this call? |
| 7 | [`signed_approval.py`](ovc_verify/signed_approval.py) | Did the AP approve the OSP that asked for the call? |
| 8 | [`call_announcement.py`](ovc_verify/call_announcement.py) | All of these in order: may the name be shown? |
| 9 | [`vets.py`](ovc_verify/vets.py) | Who checked the company, the number and the name? |

To see how they fit together first, read `check_announcement` in [`call_announcement.py`](ovc_verify/call_announcement.py), which is chapter 8. It makes all the checks on a call, in eight steps, and calls the other files for them.

The AP is the company that is calling, and the OSP is its phone company. The VCE-O signs the call for them, and the VCE-T checks it for the network of the phone that is called.

## Three rules that the code keeps

**A check returns what it checked, or raises `Refused`.** No function answers "true", because a caller can forget to look at an answer. You cannot get a `TrustRegistry` from `read_trust_registry` that has not been checked.

**The time is an argument.** So are the roots you trust and the list you hold. The library reads no clock, opens no connection and keeps nothing between calls. That is your program's work.

**The form of a message is defined once,** in the API definition. The code checks a message against that file and adds only what the file cannot say, such as that a key lies on its curve.

## Use it

```python
from ovc_verify.call_announcement import check_announcement
from ovc_verify.certificates import Root, read_revocation_list
from ovc_verify.definitions import Definition
from ovc_verify.trust_registry import read_trust_registry

revoked = read_revocation_list(crl_bytes, root_certificate, now)
registry = read_trust_registry(message, [Root(root_certificate, revoked)], now, Definition("trust-registry.yaml"))

checked = check_announcement(announcement, sender, "https://vcet.example", registry, roots, now, definitions, is_new)
checked.call.name       # the name to show
```

If a check fails, it raises `Refused`. The call then goes on without a name.

One refusal asks something of you. A VCE-O may issue its call certificates itself, and then nobody else has looked at the vets. `check_announcement` raises `VetsNeeded`: ask the VCE-O for the vets, read each with `read_vet`, and check again with `vets=`.

`now` is a `datetime` in UTC. Read the trust registry at least every five minutes, and the list of revoked certificates at least every hour.

## See it run

[`demo_vce_t`](demo_vce_t) is a small VCE-T that uses the library. A VCE-O announces a call to it, and it checks the call and any logo, gives the name to the operator and reports back. Its [README](demo_vce_t/README.md) says how to start it.

## The definitions

| Folder | Holds |
|---|---|
| [`api`](api) | The APIs that Rich Connexions defined for a demonstrator at MWC 2027. Drafts |
| [`api/earlier`](api/earlier) | The old form of the trust registry list, which stays beside the new one until every company has moved |
| [`api/proposals`](api/proposals) | Rich Connexions' proposals for the APIs of a VCE-O and a VCE-T. Drafts, not agreed |
| [`api/third-party`](api/third-party) | CAMARA's definitions, unaltered |
| [`examples`](examples) | Worked examples of the messages. [`index.yaml`](examples/index.yaml) names the definition of each |
| [`reader-test`](reader-test) | Changes to the example trust registry, and what a reader has to do with each |

## Test your own reader

[`tests/signed-example`](tests/signed-example) has a root, its list of revoked certificates, a trust registry that you should accept and one that you should refuse, as of 1 March 2027, 10:00 UTC. The names in them are invented.

`tests/test_trust_registry_reader.py` lists every way we know in which a trust registry can be wrong, `tests/test_call_announcement.py` does so for a call, and `tests/test_vets.py` for a vet. Run the tests with `pip install -e '.[test]'` and `pytest`.

## Licence

Rich Connexions wrote everything here except the files of the CAMARA project. Our files are under the [Apache License 2.0](LICENSE), copyright 2026 Rich Connexions Ltd. You may use, change and sell what you make from them on its terms, and there is no warranty.

The files in [`api/third-party`](api/third-party) whose names start with `camara-` are the CAMARA project's own, unaltered, and under the licence that each of them names.
