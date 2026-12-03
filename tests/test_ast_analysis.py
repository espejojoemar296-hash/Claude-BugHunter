import unittest

from cbh.ast_analysis import analyze_python


class PythonAstAnalysisTests(unittest.TestCase):
    def test_tracks_request_data_to_security_sensitive_sinks(self):
        source = """
from flask import request
import requests
import subprocess

def handler(cursor):
    user = request.args.get("name")
    query = f"SELECT * FROM users WHERE name = '{user}'"
    cursor.execute(query)
    destination = request.args.get("url")
    requests.get(destination)
    command = "ping " + user
    subprocess.run(command, shell=True)
    filename = request.args.get("file")
    open(filename).read()
    eval(user)
"""
        findings = analyze_python(source)
        categories = {item["category"] for item in findings}
        self.assertIn("tainted_sql_query", categories)
        self.assertIn("tainted_ssrf_request", categories)
        self.assertIn("tainted_command_execution", categories)
        self.assertIn("tainted_file_path", categories)
        self.assertIn("tainted_dynamic_execution", categories)
        self.assertTrue(all(item["line"] > 0 and item["trace"] for item in findings))

    def test_flags_unsafe_deserialization_and_jwt_configuration(self):
        source = """
import pickle
import yaml
import jwt

def load(data):
    pickle.loads(data)
    yaml.load(data)
    jwt.decode(data, options={"verify_signature": False})
"""
        categories = {item["category"] for item in analyze_python(source)}
        self.assertIn("unsafe_pickle_load", categories)
        self.assertIn("unsafe_yaml_load", categories)
        self.assertIn("weak_jwt_verification", categories)

    def test_parameterized_query_and_fixed_url_are_not_tainted_sinks(self):
        source = """
def handler(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    requests.get("https://api.example.test/health")
"""
        self.assertEqual(analyze_python(source), [])

    def test_invalid_or_oversized_source_returns_no_candidates(self):
        self.assertEqual(analyze_python("def broken("), [])
        self.assertEqual(analyze_python("x" * 1_500_001), [])


    def test_detects_keyword_arguments_at_network_and_file_sinks(self):
        source = """
from django.http import HttpRequest
def handler(request):
    destination = request.GET.get("url")
    requests.get(url=destination)
    filename = request.POST.get("file")
    open(file=filename)
"""
        findings = analyze_python(source)
        pairs = {(item["category"], item["line"]) for item in findings}
        self.assertIn(("tainted_ssrf_request", 5), pairs)
        self.assertIn(("tainted_file_path", 7), pairs)

    def test_detects_fastapi_request_query_params_at_keyword_sinks(self):
        source = """
async def handler(request):
    destination = request.query_params.get("next")
    httpx.get(url=destination)
"""
        findings = analyze_python(source)
        self.assertEqual(
            [(item["category"], item["line"]) for item in findings],
            [("tainted_ssrf_request", 4)],
        )

    def test_keyword_argument_fixed_values_are_not_tainted(self):
        source = """
def handler():
    requests.get(url="https://example.test/health")
    open(file="/tmp/fixed.txt")
"""
        self.assertEqual(analyze_python(source), [])

    def test_tracks_flask_request_import_alias(self):
        source = """
from flask import request as incoming
def handler():
    target = incoming.args.get("target")
    requests.get(url=target)
"""
        findings = analyze_python(source)
        self.assertEqual(
            [(item["category"], item["line"]) for item in findings],
            [("tainted_ssrf_request", 5)],
        )

if __name__ == "__main__":
    unittest.main()
