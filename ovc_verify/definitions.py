"""Checks a message against its published definition, so that the form of a message is written down in one place only."""
import copy
import pathlib

import yaml
from jsonschema import Draft202012Validator

from ovc_verify import Refused


class Definition:
    """One OpenAPI file, such as trust-registry.yaml."""

    def __init__(self, path):
        self._components = yaml.safe_load(pathlib.Path(path).read_text(encoding="utf-8"))["components"]
        self._validators = {}

    def check(self, schema, value, except_in=None):
        """Refuses a value that does not fit this schema. except_in: a list whose items are not looked at, only counted as a list."""
        error = next(self._validator(schema, except_in).iter_errors(value), None)
        if error:
            place = "/".join(map(str, error.absolute_path)) or "the whole"
            raise Refused(f"it does not fit the definition of {schema}, at {place}: {error.message[:200]}")

    def known(self, schema, value):
        """The value without the members, at any depth, that this schema does not name. Nothing has been checked yet, so the
        value may be anything, and what is left still has to pass `check`."""
        return self._known(self._components["schemas"][schema], value)

    def has(self, schema, path):
        """Whether this schema names a member. One inside another is written with a slash, such as `accreditations/until`."""
        return self._at(schema, path) is not None

    def choices(self, schema, path):
        """The values that a member, or each item of it, may have."""
        return self._items(self._at(schema, path))["enum"]

    def _known(self, rules, value):
        rules = self._resolved(rules)
        if isinstance(value, list) and "items" in rules:
            return [self._known(rules["items"], item) for item in value]
        if isinstance(value, dict) and "properties" in rules:
            return {name: self._known(rules["properties"][name], item) for name, item in value.items() if name in rules["properties"]}
        return value

    def _at(self, schema, path):
        rules = self._components["schemas"][schema]
        for name in path.split("/"):
            rules = self._items(rules).get("properties", {}).get(name)
            if rules is None:
                return None
        return rules

    def _items(self, rules):
        rules = self._resolved(rules)
        return self._items(rules["items"]) if "items" in rules else rules

    def _resolved(self, rules):
        """Follows `$ref`, which here always points into the same file."""
        while "$ref" in rules:
            place, rules = rules["$ref"].removeprefix("#/components/").split("/"), self._components
            for name in place:
                rules = rules[name]
        return rules

    def _validator(self, schema, except_in):
        if (schema, except_in) not in self._validators:
            rules = copy.deepcopy(self._components["schemas"][schema])
            if except_in:
                rules["properties"][except_in] = {"type": "array"}
            self._validators[schema, except_in] = Draft202012Validator({**rules, "components": self._components})
        return self._validators[schema, except_in]
