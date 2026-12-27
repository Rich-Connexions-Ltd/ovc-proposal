# A small VCE-T that runs on the library

A VCE-O announces a call to it, and it checks the call and any logo, gives the name to the operator and reports back. The [first page](__init__.py) says what to read first.

From the folder above this one:

```
pip install -e '.[demo]'
python -m demo_vce_t settings.json
```

[`settings-example.json`](settings-example.json) shows what it needs. `camara` is the version of the two CAMARA APIs that the operator speaks: 0.1.0 shows the name, and 0.2.0 can show a logo too. For that, the operator has to take the picture from you first, in a way that they leave open. [`operator_with_logos.py`](operator_with_logos.py) says what else they leave open.

[`api/third-party`](../api/third-party) has the definitions of both versions as CAMARA published them (Apache 2.0). Those of 0.2.0 are from release r2.4 of [VerifiedCaller](https://github.com/camaraproject/VerifiedCaller/releases/tag/r2.4).

The program expects a server in front of it that checks the certificate of whoever connects, as [`web.py`](web.py) explains. It is a demonstration and not a product: it keeps everything in memory, and forgets which calls it has heard when it stops.
