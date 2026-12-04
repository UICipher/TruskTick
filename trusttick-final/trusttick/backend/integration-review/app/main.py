import json
from datetime import datetime

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import ValidationError

from app.agentdna.guards import GuardDeniedError
from app.agents.matcher import MatcherAgent, MatcherTools
from app.agents.reader import ReaderAgent
from app.agents.report import ReportAgent
from app.agents.verdict import VerdictAgent
from app.config import settings, validate_timezone
from app.guardian.hooks import GuardianHooks
from app.ledger.repository import LedgerRepository
from app.ledger.state_store import DuplicateLedgerIdError, StateStore
from app.ledger.upload import LedgerCsvError, parse_ledger_csv
from app.llm.gemini import GeminiProvider
from app.llm.mock import MockProvider
from app.schemas import (
    ExtractedPayment,
    HistoryItem,
    HistoryResponse,
    LedgerCountResponse,
    LedgerUploadRequest,
    LedgerUploadResponse,
    MatchResult,
    PipelineStep,
    ReportResponse,
    StepStatus,
    VerifyRequest,
    VerifyResponse,
    VerdictLabel,
)
from app.services.verification import VerificationService


def build_service() -> VerificationService:
    # Fail before any receipt can be silently downgraded because zoneinfo data is missing.
    validate_timezone(settings.default_timezone)
    mode = settings.llm_mode
    if mode == "gemini":
        if not settings.gemini_api_key:
            raise RuntimeError("GEMINI_API_KEY is required when TRUSTTICK_LLM_MODE=gemini.")
        provider = GeminiProvider(settings.gemini_api_key, settings.gemini_model)
    elif mode == "mock":
        provider = MockProvider()
    else:
        raise RuntimeError("TRUSTTICK_LLM_MODE must be 'mock' or 'gemini'.")
    guardian = GuardianHooks()
    raw_state = StateStore(settings.state_db_path)
    guarded_state = guardian.governor.create_guarded_state_store(
        raw_state, default_read_agent_id="report_agent"
    )
    ledger = LedgerRepository(settings.ledger_path, raw_state)
    raw_tools = MatcherTools(ledger, raw_state, settings.default_timezone)
    guarded_tools = guardian.governor.create_guarded_matcher_tools(
        raw_tools, default_agent_id="matcher_agent"
    )
    return VerificationService(
        reader=ReaderAgent(provider),
        matcher=MatcherAgent(guarded_tools),
        verdict=VerdictAgent(provider),
        guardian=guardian,
        state=guarded_state,
    )


def create_app(service: VerificationService | None = None) -> FastAPI:
    if not ExtractedPayment.model_config.get("frozen") or not MatchResult.model_config.get("frozen"):
        raise RuntimeError("Layer 2 frozen app.schemas.ExtractedPayment and MatchResult are required.")
    application = FastAPI(title="TrustTick", version="0.1.0", description="Synthetic payment receipt verification demo")
    allowed_origins = [origin.strip() for origin in settings.cors_origins.split(",") if origin.strip()]
    application.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    active_service = service

    @application.on_event("startup")
    def initialize_service() -> None:
        nonlocal active_service
        if active_service is None:
            # The production path validates TRUSTTICK_DEFAULT_TZ inside build_service.
            active_service = build_service()

    def get_service() -> VerificationService:
        if active_service is None:
            raise RuntimeError("TrustTick service has not started.")
        return active_service

    @application.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "llm_mode": settings.llm_mode}

    @application.post("/verify", response_model=VerifyResponse)
    async def verify(image: UploadFile = File(...), shop_id: str = Form(...)) -> VerifyResponse:
        content = await image.read(settings.max_image_bytes + 1)
        if len(content) > settings.max_image_bytes:
            raise HTTPException(status_code=413, detail="Image exceeds the configured upload limit.")
        try:
            request = VerifyRequest(image=content, shop_id=shop_id)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors()) from exc
        return get_service().verify(request.image, request.shop_id)

    @application.post("/ledger/upload", response_model=LedgerUploadResponse)
    async def upload_ledger(
        shop_id: str = Form(...),
        file: UploadFile = File(...),
        mode: str = Form("replace"),
    ) -> LedgerUploadResponse:
        try:
            request = LedgerUploadRequest(shop_id=shop_id, mode=mode)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors()) from exc
        content = await file.read(settings.max_ledger_bytes + 1)
        if len(content) > settings.max_ledger_bytes:
            raise HTTPException(status_code=422, detail=f"CSV exceeds the {settings.max_ledger_bytes}-byte upload limit.")
        try:
            rows = parse_ledger_csv(content, settings.max_ledger_rows, settings.default_timezone)
        except LedgerCsvError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        try:
            count = get_service().state.write_shop_ledger(request.shop_id, rows, request.mode)
        except DuplicateLedgerIdError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return LedgerUploadResponse(shop_id=request.shop_id, mode=request.mode, uploaded_rows=len(rows), ledger_count=count)

    @application.get("/ledger/count", response_model=LedgerCountResponse)
    def ledger_count(
        shop_id: str = Query(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$"),
    ) -> LedgerCountResponse:
        return LedgerCountResponse(shop_id=shop_id, count=get_service().state.ledger_count(shop_id))

    @application.get("/report", response_model=ReportResponse)
    def report(
        shop_id: str = Query(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$"),
        range: str = "week",
    ) -> ReportResponse:
        if range not in {"day", "week"}:
            raise HTTPException(status_code=422, detail="range must be 'day' or 'week'.")
        svc = get_service()
        try:
            if hasattr(svc.guardian, "guard_operation"):
                return svc.guardian.guard_operation(
                    "report_agent",
                    "read_events",
                    lambda: ReportAgent(svc.state).build(range, shop_id),  # type: ignore[arg-type]
                )
            return ReportAgent(svc.state).build(range, shop_id)  # type: ignore[arg-type]
        except GuardDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @application.get("/history", response_model=HistoryResponse)
    def history(
        shop_id: str = Query(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$"),
        limit: int = Query(20, ge=1),
    ) -> HistoryResponse:
        svc = get_service()
        capped_limit = min(limit, 100)
        try:
            if hasattr(svc.state, "_guard"):
                rows = svc.state.history_rows(shop_id, capped_limit, agent_id="report_agent")
            elif hasattr(svc.guardian, "guard_operation"):
                rows = svc.guardian.guard_operation(
                    "report_agent",
                    "read_events",
                    svc.state.history_rows,
                    shop_id,
                    capped_limit,
                )
            else:
                rows = svc.state.history_rows(shop_id, capped_limit)
        except GuardDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        items = [
            HistoryItem(
                id=row[0],
                created_at=datetime.fromisoformat(row[1]),
                verdict=VerdictLabel(row[2]),
                risk_score=row[3],
                reason=row[4],
                txn_id=row[5],
                amount=row[6],
                sender=row[7],
                steps=[
                    PipelineStep(
                        agent=step["agent"],
                        status=StepStatus(step["status"]),
                        detail=step.get("detail"),
                    )
                    for step in json.loads(row[8])
                ],
            )
            for row in rows
        ]
        return HistoryResponse(shop_id=shop_id, items=items)

    return application


app = create_app()
