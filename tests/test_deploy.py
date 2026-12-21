import deploy


def test_deployment_settings(monkeypatch):
    seen = {}

    class Source:
        def deploy(self, **kwargs):
            seen.update(kwargs)

    monkeypatch.setattr(deploy.maintenance, "from_source", lambda **kwargs: seen.update(kwargs) or Source())
    deploy.main()
    assert seen["entrypoint"] == "flow/maintenance_flow.py:maintenance"
    assert seen["name"] == "maintenance" and seen["work_pool_name"] == "kubernetes-pool"
    assert (seen["schedule"].cron, seen["schedule"].timezone) == ("0 8 * * *", "Europe/Berlin")
    limit = seen["concurrency_limit"]
    assert (limit.limit, limit.collision_strategy) == (1, "CANCEL_NEW")
    assert seen["job_variables"] == {
        "image": "ghcr.io/the-episerve-consortium/workflow-prefect__maintenance:latest",
        "image_pull_policy": "Always", "service_account_name": "maintenance"}
