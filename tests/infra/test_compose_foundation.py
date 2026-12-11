"""Phase 1 infrastructure and repository structure verification tests."""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class ComposeFoundationTests(unittest.TestCase):
    def test_phase1_monorepo_directories_exist(self) -> None:
        expected = [
            "frontend",
            "backend",
            "docs",
            "infrastructure",
            "tests",
            ".github",
            "docker-compose.yml",
            ".env.example",
            ".gitignore",
            "README.md",
        ]
        for item in expected:
            self.assertTrue((ROOT / item).exists(), f"Missing Phase 1 artifact: {item}")

    def test_docker_compose_uses_non_conflicting_postgres_port(self) -> None:
        compose_text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("pgvector/pgvector:pg16", compose_text)
        self.assertIn("redis:7-alpine", compose_text)
        self.assertIn("${POSTGRES_HOST_PORT:-5434}:5432", compose_text)
        self.assertNotIn("celery", compose_text.lower())


if __name__ == "__main__":
    unittest.main()
