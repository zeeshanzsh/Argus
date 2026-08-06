import asyncio
import logging
import os

import dashboard
import ml_detector
import orchestrator
import rules
import streaming

os.makedirs("/app/logs", exist_ok=True)
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("/app/logs/argus.log"),
    ],
)
logger = logging.getLogger("argus")


async def _supervise(name: str, run) -> None:
    """Run a pipeline stage forever. Each stage already retries within its
    own loop on a per-cycle error; this is the outer safety net for
    anything that escapes that (e.g. Redis unreachable at startup) --
    restart just this stage rather than taking down the others."""
    while True:
        try:
            await run()
        except Exception:
            logger.exception("%s crashed, restarting in 5s", name)
            await asyncio.sleep(5)


async def main() -> None:
    logger.info(
        "Starting Argus: "
        "streaming -> {rules, ml_detector} -> orchestrator -> LLM analysts, dashboard on :%d",
        dashboard.PORT,
    )
    await asyncio.gather(
        _supervise("streaming", streaming.run),
        _supervise("rules", rules.run),
        _supervise("ml_detector", ml_detector.run),
        _supervise("orchestrator", orchestrator.run),
        _supervise("dashboard", dashboard.run),
    )


if __name__ == "__main__":
    asyncio.run(main())
