"""Nothing here may need what is not in this repository."""
import ast
import pathlib
import re
import sys
import tomllib

HERE = pathlib.Path(__file__).parents[1]
SOURCES = sorted(HERE.rglob("*.py"))
PACKAGES = {"pyyaml": "yaml"}  # where the name to import is not the name to install


def imported(path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (name.name.partition(".")[0] for name in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{path}: name the module in full"
            yield node.module.partition(".")[0]


def test_code_imports_only_the_standard_library_and_what_pyproject_names():
    project = tomllib.loads((HERE / "pyproject.toml").read_text())["project"]
    install = lambda wanted: {PACKAGES.get(name, name) for name in (re.match(r"[\w-]+", each)[0].lower() for each in wanted)}
    code = install(project["dependencies"]) | {"ovc_verify"}
    more = {name: install(wanted) for name, wanted in project["optional-dependencies"].items()}
    demo = code | more["demo"] | {"demo_vce_t"}  # the library must not need any of this
    tests = demo | more["test"] | {"signing_kit", "call_kit", "example_call"}
    assert len(SOURCES) > 5
    for path in SOURCES:
        allowed = {"tests": tests, "demo_vce_t": demo, "ovc_verify": code}[path.relative_to(HERE).parts[0]]
        assert not set(imported(path)) - allowed - sys.stdlib_module_names, path
