from datetime import datetime, timezone
from sqlalchemy import create_engine, String, Integer, Float, JSON, DateTime, ForeignKey, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from .config import settings


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


engine = create_engine(
    settings.db_url,
    connect_args={"check_same_thread": False} if settings.db_url.startswith("sqlite") else {},
)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    created: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    kind: Mapped[str] = mapped_column(String(16))          # apk | url | qr | lure | upi | doc | deepfake
    lang: Mapped[str] = mapped_column(String(4), default="en")
    verdict: Mapped[str] = mapped_column(String(16))
    score: Mapped[float] = mapped_column(Float)
    result: Mapped[dict] = mapped_column(JSON)
    sample_id: Mapped[int | None] = mapped_column(ForeignKey("samples.id"), nullable=True)
    consent_share: Mapped[int] = mapped_column(Integer, default=0)


class Sample(Base):
    __tablename__ = "samples"
    id: Mapped[int] = mapped_column(primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    package: Mapped[str | None] = mapped_column(String(255), nullable=True)
    cert_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    verdict: Mapped[str] = mapped_column(String(16))
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Indicator(Base):
    __tablename__ = "indicators"
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))           # hash | cert | domain | mule_vpa | device_tok
    value: Mapped[str] = mapped_column(String(255), index=True)  # attacker/hashed artefact only; never raw PII
    sample_id: Mapped[int | None] = mapped_column(ForeignKey("samples.id"), nullable=True)
    source: Mapped[str] = mapped_column(String(40), default="apkshield")
    created: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Campaign(Base):
    __tablename__ = "campaigns"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(80))
    sample_count: Mapped[int] = mapped_column(Integer, default=0)
    created: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class DecisionRecord(Base):
    __tablename__ = "decisions"
    id: Mapped[int] = mapped_column(primary_key=True)
    trace_id: Mapped[str] = mapped_column(String(48), unique=True, index=True)
    event_type: Mapped[str] = mapped_column(String(16))     # txn | auth | loan | scan
    action: Mapped[str] = mapped_column(String(16))         # allow | step_up | hold
    risk_score: Mapped[float] = mapped_column(Float)
    latency_ms: Mapped[float] = mapped_column(Float)
    lang: Mapped[str] = mapped_column(String(4), default="en")
    account_token: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    device_token: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    payee_token: Mapped[str | None] = mapped_column(String(64), nullable=True)
    shap_reasons: Mapped[list] = mapped_column(JSON, default=list)
    explanation: Mapped[dict] = mapped_column(JSON, default=dict)
    stage_timings: Mapped[dict] = mapped_column(JSON, default=dict)
    ground_truth: Mapped[int | None] = mapped_column(Integer, nullable=True)   # 0 benign, 1 fraud (for metrics/drift)
    analyst_label: Mapped[int | None] = mapped_column(Integer, nullable=True)  # 0 false positive, 1 confirmed fraud
    review_status: Mapped[str] = mapped_column(String(16), default="auto")     # auto | pending | resolved
    created: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ConsentRecord(Base):
    __tablename__ = "consents"
    id: Mapped[int] = mapped_column(primary_key=True)
    subject_token: Mapped[str] = mapped_column(String(64), index=True)
    purpose: Mapped[str] = mapped_column(String(48))        # indicator_sharing | msme_trust | rescue_report
    granted: Mapped[int] = mapped_column(Integer, default=1)
    scope: Mapped[dict] = mapped_column(JSON, default=dict)
    created: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    trace_id: Mapped[str | None] = mapped_column(String(48), index=True, nullable=True)
    actor: Mapped[str] = mapped_column(String(48))
    action: Mapped[str] = mapped_column(String(64))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class MSMETrustRecord(Base):
    __tablename__ = "msme_trust"
    id: Mapped[int] = mapped_column(primary_key=True)
    entity_token: Mapped[str] = mapped_column(String(64), index=True)
    business_name: Mapped[str] = mapped_column(String(120))
    trust_score: Mapped[float] = mapped_column(Float)
    tier: Mapped[str] = mapped_column(String(24))
    badge_hash: Mapped[str] = mapped_column(String(64))
    signals: Mapped[dict] = mapped_column(JSON, default=dict)
    created: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class FederatedRound(Base):
    __tablename__ = "federated_rounds"
    id: Mapped[int] = mapped_column(primary_key=True)
    round_num: Mapped[int] = mapped_column(Integer)
    epsilon_spent: Mapped[float] = mapped_column(Float)
    noise_multiplier: Mapped[float] = mapped_column(Float)
    participants: Mapped[list] = mapped_column(JSON, default=list)
    metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    created: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


def init_db():
    Base.metadata.create_all(engine)


def get_session():
    with SessionLocal() as s:
        yield s
