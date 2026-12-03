"""Deepfake Voice-Clone, Liveness, SIM-Swap & Synthetic Identity Checks (O5)."""
from __future__ import annotations

import io
import wave
from typing import Any
import numpy as np


def analyze_voice_bytes(audio_bytes: bytes) -> dict[str, Any]:
    """Analyze WAV PCM audio for synthetic vocoder / voice-clone artifacts.
    Natural human speech has micro-jitter in zero-crossing & energy variance across frames;
    overly flat spectral/energy variance or robotic periodicity raises voice_spoof_score."""
    try:
        with wave.open(io.BytesIO(audio_bytes), "rb") as wf:
            n_frames = wf.getnframes()
            sr = wf.getframerate() or 16000
            sampwidth = wf.getsampwidth()
            raw = wf.readframes(min(n_frames, sr * 15))
        dtype = np.int16 if sampwidth == 2 else np.uint8
        samples = np.frombuffer(raw, dtype=dtype).astype(np.float32)
        if dtype == np.int16:
            samples /= 32768.0
        else:
            samples = (samples - 128.0) / 128.0

        if len(samples) < 400:
            return {"voice_spoof_score": 0.15, "duration_sec": 0.0, "pitch_jitter": 0.0, "spectral_flatness": 0.0}

        frame_len = max(160, sr // 50)
        n_win = len(samples) // frame_len
        frames = samples[: n_win * frame_len].reshape(n_win, frame_len)
        rms = np.sqrt(np.mean(frames ** 2, axis=1)) + 1e-6
        zcr = np.mean(np.abs(np.diff(np.signbit(frames).astype(np.int8), axis=1)), axis=1)

        # Unnatural pause absence + hyper-uniform ZCR across voiced frames
        voiced = rms > np.percentile(rms, 35)
        zcr_std = float(np.std(zcr[voiced])) if np.any(voiced) else 0.0
        silence_ratio = float(np.mean(rms < 0.015))
        fft_mag = np.abs(np.fft.rfft(samples[: min(len(samples), sr * 3)])) + 1e-8
        geom_mean = float(np.exp(np.mean(np.log(fft_mag))))
        arith_mean = float(np.mean(fft_mag))
        flatness = geom_mean / arith_mean

        spoof = 0.0
        if zcr_std < 0.012:
            spoof += 0.42
        if silence_ratio < 0.03:
            spoof += 0.25
        if flatness > 0.45:
            spoof += 0.30
        spoof = min(1.0, round(spoof, 3))
        return {
            "voice_spoof_score": spoof,
            "duration_sec": round(len(samples) / sr, 2),
            "zcr_std": round(zcr_std, 4),
            "silence_ratio": round(silence_ratio, 3),
            "spectral_flatness": round(flatness, 3),
        }
    except Exception:
        return {"voice_spoof_score": 0.1, "duration_sec": 0.0, "error": "non-wav-fallback"}


def assess_onboarding(
    sim_swap_hours: float = 999.0,
    liveness_score: float = 0.95,
    voice_spoof_score: float = 0.05,
    device_account_reuse: int = 1,
    pii_velocity_24h: int = 1,
    audio_bytes: bytes | None = None,
) -> dict[str, Any]:
    voice_detail = analyze_voice_bytes(audio_bytes) if audio_bytes else None
    eff_voice = voice_detail["voice_spoof_score"] if voice_detail else float(voice_spoof_score)

    reasons: list[str] = []
    score = 0.0
    if eff_voice >= 0.6:
        reasons.append("VOICE_CLONE_RISK")
        score += eff_voice * 45.0
    if liveness_score < 0.5:
        reasons.append("LIVENESS_FAIL")
        score += (1.0 - liveness_score) * 45.0
    if sim_swap_hours <= 48.0:
        reasons.append("SIM_SWAP_RECENT")
        score += 35.0 if sim_swap_hours <= 12.0 else 22.0
    if device_account_reuse >= 3:
        reasons.append("DEVICE_REUSE")
        score += min(35.0, device_account_reuse * 9.0)
    if pii_velocity_24h >= 3:
        reasons.append("DEVICE_REUSE")
        score += 20.0

    score = min(100.0, round(score, 1))
    action = "hold" if score >= 65 else "step_up" if score >= 35 else "allow"
    return {
        "action": action,
        "risk_score": score,
        "voice_spoof_score": eff_voice,
        "liveness_score": float(liveness_score),
        "sim_swap_hours": float(sim_swap_hours),
        "device_account_reuse": int(device_account_reuse),
        "reason_codes": list(dict.fromkeys(reasons)),
        "voice_detail": voice_detail,
    }
