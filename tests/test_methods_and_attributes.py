"""Every method is scanned, and values stored on `self` keep their unknown origin."""

from aiverify.analyzer.engine import detect_issues


def found(code):
    return [(i["type"], i["line"]) for i in detect_issues(code)["issues"]]


def test_same_named_methods_in_two_classes_are_both_scanned():
    code = ("import os\n"
            "class A:\n    def run(self):\n        os.system(input())\n"
            "class B:\n    def run(self):\n        os.system(input())\n")
    assert found(code) == [("CommandInjection", 4), ("CommandInjection", 7)]


def test_second_class_based_view_is_scanned():
    code = ("from flask import request\nfrom flask.views import MethodView\n"
            "class Home(MethodView):\n    def get(self):\n        return 'ok'\n"
            "class Calc(MethodView):\n    def get(self):\n        return str(eval(request.args['q']))\n")
    assert ("EvalTainted", 8) in found(code)


CLASS = ("import subprocess\nclass Tool:\n    def __init__(self, command{ann}):\n"
         "        self.command = {value}\n    def run(self):\n"
         "        subprocess.run(self.command, shell=True)\n")


def test_attribute_from_parameter_has_unknown_origin():
    assert found(CLASS.format(ann="", value="command")) == [("OSCommand", 6)]
    assert found(CLASS.format(ann=": str", value="command")) == [("OSCommand", 6)]


def test_constant_or_numeric_attribute_is_not_reported():
    assert found(CLASS.format(ann="", value="'ls -l'")) == []
    assert found(CLASS.format(ann=": int", value="command")) == []
