import logging
from typing import Tuple

import requests

from cartography.util import make_requests_url


logger = logging.getLogger(__name__)


def paginate_request(url: str, access_token: str):
    items, _ = paginate_request_checked(url, access_token)
    return items


def paginate_request_checked(url: str, access_token: str) -> Tuple[list, bool]:
    """
    Return the items and whether every page was read. A caller that deletes what it did not see must skip that
    cleanup when the second value is False.
    """
    items: list = []
    while url:
        response = make_requests_url(url, access_token, return_raw=True)

        if not isinstance(response, requests.Response):
            return items, False

        try:
            data = response.json()
        except requests.exceptions.JSONDecodeError:
            logger.warning(f"Failed to decode JSON from response for URL: {url}")
            return items, False

        if isinstance(data, list):
            items.extend(data)
        elif isinstance(data, dict):
            items.append(data)

        if "next" in response.links:
            url = response.links["next"]["url"]
        else:
            url = None

    return items, True
