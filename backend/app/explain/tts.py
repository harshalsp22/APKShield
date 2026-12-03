"""Voice output. gTTS if installed (needs internet). Production: Bhashini. Returns mp3 bytes or None."""
import io

GTTS_LANG = {"en": "en", "hi": "hi", "kn": "kn"}


def speak(text: str, lang: str = "en"):
    try:
        from gtts import gTTS
        buf = io.BytesIO()
        gTTS(text=text, lang=GTTS_LANG.get(lang, "en")).write_to_fp(buf)
        return buf.getvalue()
    except Exception:
        return None  # frontend falls back to the browser SpeechSynthesis API
