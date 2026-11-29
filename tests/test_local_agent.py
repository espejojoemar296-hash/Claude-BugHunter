import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cbh import local_agent


class LocalAgentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.state = Path(self.temp.name) / "agent"
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def test_only_allowlisted_actions_can_be_queued(self):
        for action in local_agent.ACTIONS:
            task_id = local_agent.enqueue(action, self.state)
            self.assertEqual(len(task_id), 32)
        with self.assertRaises(ValueError):
            local_agent.enqueue("shell", self.state)

    def test_queue_payload_contains_no_command_or_arguments(self):
        task_id = local_agent.enqueue("health", self.state)
        task = json.loads((self.state / "pending" / (task_id + ".json")).read_text())
        self.assertEqual(set(task), {"schema", "id", "action", "created_at"})
        self.assertEqual(task["action"], "health")

    def test_run_once_processes_health_and_moves_result(self):
        task_id = local_agent.enqueue("health", self.state)
        result = local_agent.run_once(self.state, self.repo)
        self.assertEqual(result["status"], "completed")
        saved = json.loads((self.state / "completed" / (task_id + ".json")).read_text())
        self.assertFalse(saved["result"]["network_used"])
        self.assertFalse((self.state / "pending" / (task_id + ".json")).exists())

    def test_unknown_action_in_tampered_queue_fails_closed(self):
        task_id = local_agent.enqueue("health", self.state)
        task_path = self.state / "pending" / (task_id + ".json")
        task = json.loads(task_path.read_text())
        task["action"] = "run-shell"
        task_path.write_text(json.dumps(task))
        result = local_agent.run_once(self.state, self.repo)
        self.assertEqual(result["status"], "failed")
        self.assertIn("invalid task", result["error"])

    def test_emergency_stop_blocks_task_execution(self):
        marker = Path(self.temp.name) / "stop" / "emergency-stop.json"
        with patch.dict(os.environ, {"CBH_EMERGENCY_STOP_FILE": str(marker)}):
            from cbh.safety import engage_emergency_stop
            engage_emergency_stop("test stop")
            local_agent.enqueue("health", self.state)
            result = local_agent.run_once(self.state, self.repo)
            self.assertEqual(result["status"], "failed")
            self.assertIn("emergency stop", result["error"])

    def test_symlinked_state_path_is_rejected(self):
        real = Path(self.temp.name) / "real"
        real.mkdir()
        link = Path(self.temp.name) / "linked"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(ValueError):
            local_agent.enqueue("health", link)

    def test_failed_self_test_is_not_reported_as_completed(self):
        local_agent.enqueue("self-test", self.state)
        failed = type("Completed", (), {"returncode": 1, "stdout": "unit test failed"})()
        with patch("cbh.local_agent.subprocess.run", return_value=failed):
            result = local_agent.run_once(self.state, self.repo)
        self.assertEqual(result["status"], "failed")
        self.assertIn("unit test failed", result["error"])

    def test_run_once_empty_queue(self):
        self.assertIsNone(local_agent.run_once(self.state, self.repo))


if __name__ == "__main__":
    unittest.main()
