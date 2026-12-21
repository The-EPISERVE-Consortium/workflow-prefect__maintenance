"""Register the flow: PREFECT_API_URL=https://prefect.episerve.zib.de/api python deploy.py"""
from prefect.client.schemas.objects import ConcurrencyLimitConfig, ConcurrencyLimitStrategy
from prefect.runner.storage import GitRepository
from prefect.schedules import Cron

from flow.maintenance_flow import maintenance

REPO = "https://github.com/The-EPISERVE-Consortium/workflow-prefect__maintenance"
IMAGE = "ghcr.io/the-episerve-consortium/workflow-prefect__maintenance:latest"


def main():
    maintenance.from_source(
        source=GitRepository(url=REPO, branch="main"),
        entrypoint="flow/maintenance_flow.py:maintenance",
    ).deploy(
        name="maintenance",
        work_pool_name="kubernetes-pool",
        schedule=Cron("0 8 * * *", timezone="Europe/Berlin"),
        concurrency_limit=ConcurrencyLimitConfig(limit=1, collision_strategy=ConcurrencyLimitStrategy.CANCEL_NEW),
        job_variables={"image": IMAGE, "image_pull_policy": "Always", "service_account_name": "maintenance"},
    )


if __name__ == "__main__":
    main()
