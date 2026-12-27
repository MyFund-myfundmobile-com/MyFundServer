"""
Address suggestions as people type (Google Places API (New)), limited to
Nigeria. Picking a suggestion gives an exact map location, which we pass
to Shipbubble (latitude/longitude) so the courier gets a precise point,
not a guess from free text.

The key stays on the server: the app calls our two endpoints
(merch/address/suggest/ and merch/address/place/<id>/). A
session token per typing session groups the lookups into one billed
session.
"""
import logging

import requests
from django.conf import settings

logger = logging.getLogger(__name__)

TIMEOUT = 8
BASE = "https://places.googleapis.com/v1"


class PlacesError(Exception):
    pass


def is_configured() -> bool:
    return bool(getattr(settings, "GOOGLE_PLACES_API_KEY", ""))


def _headers(field_mask: str) -> dict:
    return {
        "X-Goog-Api-Key": settings.GOOGLE_PLACES_API_KEY,
        "X-Goog-FieldMask": field_mask,
        "Content-Type": "application/json",
    }


def suggest(text: str, session: str = "") -> list[dict]:
    """-> [{place_id, main, secondary, description}]"""
    text = (text or "").strip()
    if len(text) < 3 or not is_configured():
        return []
    body = {"input": text[:200], "includedRegionCodes": ["ng"]}
    if session:
        body["sessionToken"] = session[:100]
    try:
        response = requests.post(
            f"{BASE}/places:autocomplete", json=body, timeout=TIMEOUT,
            headers=_headers("suggestions.placePrediction.placeId,suggestions.placePrediction.text.text,"
                             "suggestions.placePrediction.structuredFormat"),
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        logger.warning("Places autocomplete failed: %s", exc)
        raise PlacesError("Address suggestions are unavailable right now.") from exc
    results = []
    for suggestion in response.json().get("suggestions") or []:
        prediction = suggestion.get("placePrediction") or {}
        fmt = prediction.get("structuredFormat") or {}
        if not prediction.get("placeId"):
            continue
        results.append({
            "place_id": prediction["placeId"],
            "main": (fmt.get("mainText") or {}).get("text") or (prediction.get("text") or {}).get("text", ""),
            "secondary": (fmt.get("secondaryText") or {}).get("text", ""),
            "description": (prediction.get("text") or {}).get("text", ""),
        })
    return results[:6]


def place(place_id: str, session: str = "") -> dict:
    """-> {address, lat, lng} for a suggestion the person picked."""
    if not is_configured():
        raise PlacesError("Address suggestions aren't set up.")
    params = {"sessionToken": session[:100]} if session else {}
    try:
        response = requests.get(f"{BASE}/places/{place_id}", params=params, timeout=TIMEOUT,
                                headers=_headers("formattedAddress,location"))
        response.raise_for_status()
    except requests.RequestException as exc:
        logger.warning("Places details failed: %s", exc)
        raise PlacesError("We couldn't load that address. Try again or type it in full.") from exc
    data = response.json()
    location = data.get("location") or {}
    return {"address": data.get("formattedAddress", ""), "lat": location.get("latitude"),
            "lng": location.get("longitude")}
