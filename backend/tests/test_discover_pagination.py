from datetime import datetime, timezone
from unittest.mock import MagicMock

from app.services import github_discover as discover


def repo(name, stars=50):
    return {"full_name": name, "html_url": f"https://github.com/{name}", "language": "Java",
            "stargazers_count": stars, "pushed_at": datetime.now(timezone.utc).isoformat(),
            "topics": ["library"], "description": "Java library"}


def test_prompt_search_continues_after_seen_and_llm_rejection(tmp_env, monkeypatch):
    models, Session = tmp_env["models"], tmp_env["Session"]
    with Session() as db:
        for i in range(30):
            db.add(models.GithubCandidate(full_name=f"seen/repo{i}", html_url="https://github.com/seen/repo", status="dismissed"))
        db.commit()
    requests = []
    pages = {
        1: [repo(f"seen/repo{i}") for i in range(30)],
        2: [repo(f"rejected/repo{i}") for i in range(30)],
        3: [repo("new/library")],
    }
    def search(client, limiter, query, *, page=1, **kwargs):
        requests.append((page, query))
        return pages[page]

    monkeypatch.setattr(discover, "plan_github_search_queries", lambda prompt: ["language:Java stars:>1000"])
    monkeypatch.setattr(discover, "_search_github_repos", search)
    monkeypatch.setattr(discover, "match_repos_to_prompt", lambda prompt, repos, limit: [r["full_name"] for r in repos if r["full_name"].startswith("new/")])
    monkeypatch.setattr(discover, "_has_github_token", lambda: True)
    monkeypatch.setattr(discover, "http_client", lambda **kwargs: MagicMock(__enter__=lambda s: s, __exit__=lambda *a: False))
    monkeypatch.setattr(discover, "_ask_target_kind_llm", lambda **kwargs: None)
    result = discover.search_candidates(limit=1, prompt="Java", min_stars=10)
    assert [item["full_name"] for item in result["items"]] == ["new/library"]
    assert [page for page, _ in requests] == [1, 2, 3]
    assert all("stars:>=10" in query and "stars:>1000" not in query for _, query in requests)
    assert result["skipped_seen"] == 30


def test_lower_star_threshold_reconsiders_previous_skip(tmp_env, monkeypatch):
    models, Session = tmp_env["models"], tmp_env["Session"]
    with Session() as db:
        db.add(models.GithubCandidate(full_name="small/project", html_url="https://github.com/small/project", status="skipped", skip_reason="low_stars"))
        db.commit()
    monkeypatch.setattr(discover, "plan_github_search_queries", lambda prompt: ["language:Java"])
    monkeypatch.setattr(discover, "_search_github_repos", lambda *a, **k: [repo("small/project")])
    monkeypatch.setattr(discover, "match_repos_to_prompt", lambda prompt, repos, limit: [r["full_name"] for r in repos])
    monkeypatch.setattr(discover, "_has_github_token", lambda: True)
    monkeypatch.setattr(discover, "http_client", lambda **kwargs: MagicMock(__enter__=lambda s: s, __exit__=lambda *a: False))
    monkeypatch.setattr(discover, "_ask_target_kind_llm", lambda **kwargs: None)
    result = discover.search_candidates(limit=1, prompt="Java", min_stars=0)
    assert result["added"] == 1
    assert result["items"][0]["full_name"] == "small/project"


def test_ghsa_search_uses_configured_minimum(tmp_env, monkeypatch):
    advisory = {"ghsa_id": "GHSA-test", "repository_advisory_url": "https://api.github.com/repos/small/project/security-advisories/GHSA-test"}
    monkeypatch.setattr(discover, "_iter_ghsa_pages", lambda *a, **k: iter([[advisory]]))
    monkeypatch.setattr(discover, "_fetch_repo", lambda *a, **k: (repo("small/project"), None))
    monkeypatch.setattr(discover, "_has_github_token", lambda: True)
    monkeypatch.setattr(discover, "http_client", lambda **kwargs: MagicMock(__enter__=lambda s: s, __exit__=lambda *a: False))
    monkeypatch.setattr(discover, "_ask_target_kind_llm", lambda **kwargs: None)
    assert discover.search_candidates(limit=1, min_stars=100)["added"] == 0
    assert discover.search_candidates(limit=1, min_stars=0)["added"] == 1
