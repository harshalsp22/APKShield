"""Verified MSME Trust Score from consented UIDAI, DigiLocker & ONDC signals (O7).
Mocked deterministic provider signals in prototype with explicit DPDP consent & verifiable badge hash."""
from __future__ import annotations

import hashlib
import hmac
from typing import Any
from ..config import settings


def compute_msme_trust(
    business_name: str,
    gstin: str,
    udyam_id: str,
    consent_granted: bool,
    uidai_ekyc_verified: bool = True,
    digilocker_docs_count: int = 3,
    ondc_orders_90d: int = 120,
    ondc_fulfillment_rate: float = 0.96,
    ondc_dispute_rate: float = 0.01,
    vintage_months: int = 24,
    lang: str = "en",
) -> dict[str, Any]:
    if not consent_granted:
        raise ValueError("Explicit DPDP consent is required before fetching UIDAI/DigiLocker/ONDC signals.")

    # Deterministic entity token (never stores raw GSTIN/Aadhaar/Udyam)
    entity_token = hmac.new(
        settings.indicator_salt.encode(),
        f"{gstin.strip().upper()}:{udyam_id.strip().upper()}".encode(),
        hashlib.sha256,
    ).hexdigest()[:24]

    uidai_pts = 25.0 if uidai_ekyc_verified else 0.0
    digi_pts = min(25.0, (8.0 if gstin else 0.0) + (8.0 if udyam_id else 0.0) + min(9.0, digilocker_docs_count * 3.0))
    ondc_vol = min(15.0, ondc_orders_90d / 10.0)
    ondc_qual = max(0.0, ondc_fulfillment_rate * 25.0 - ondc_dispute_rate * 120.0)
    vintage_pts = min(10.0, vintage_months / 3.0)

    trust_score = round(min(100.0, max(0.0, uidai_pts + digi_pts + ondc_vol + ondc_qual + vintage_pts)), 1)
    tier = "Gold Verified" if trust_score >= 80 else "Silver Verified" if trust_score >= 60 else "Watchlist"

    badge_hash = hashlib.sha256(f"{entity_token}:{trust_score}:{tier}".encode()).hexdigest()[:16]

    summary_i18n = {
        "en": f"{business_name} holds a {tier} MSME Trust Score ({trust_score}/100) backed by UIDAI eKYC, DigiLocker & ONDC records.",
        "hi": f"{business_name} का MSME ट्रस्ट स्कोर {trust_score}/100 ({tier}) है, जो UIDAI, DigiLocker और ONDC संकेतों से सत्यापित है।",
        "kn": f"{business_name} ಸಂಸ್ಥೆಯ MSME ವಿಶ್ವಾಸ ಅಂಕ {trust_score}/100 ({tier}) ಆಗಿದ್ದು UIDAI, DigiLocker ಮತ್ತು ONDC ಮೂಲಕ ದೃಢೀಕರಿಸಲಾಗಿದೆ.",
    }

    return {
        "entity_token": entity_token,
        "business_name": business_name,
        "trust_score": trust_score,
        "tier": tier,
        "badge_hash": badge_hash,
        "summary": summary_i18n.get(lang, summary_i18n["en"]),
        "breakdown": {
            "uidai_ekyc": round(uidai_pts, 1),
            "digilocker_kyb": round(digi_pts, 1),
            "ondc_commerce": round(ondc_vol + ondc_qual, 1),
            "business_vintage": round(vintage_pts, 1),
        },
        "mock_sources": {
            "uidai": "verified_ekyc" if uidai_ekyc_verified else "unverified",
            "digilocker": {"gstin_present": bool(gstin), "udyam_present": bool(udyam_id), "docs_verified": digilocker_docs_count},
            "ondc": {"orders_90d": ondc_orders_90d, "fulfillment_rate": ondc_fulfillment_rate, "dispute_rate": ondc_dispute_rate},
        },
    }
