import requests
from requests.exceptions import RequestException
from typing import List, Dict, Any, Optional


def fetch_eol_json(url: str, timeout: int = 10) -> Optional[List[Dict[str, Any]]]:
    """
    Fetch JSON data from the provided URL with error handling.

    Args:
        url (str): The API endpoint URL.
        timeout (int): Timeout for the request in seconds.

    Returns:
        list | None: Parsed JSON response as a list of version dicts, or None if failed.
    """
    try:
        response = requests.get(url, timeout=timeout)
        response.raise_for_status()  # Raises HTTPError for 4xx/5xx
        return response.json()
    except RequestException as e:
        print(f"❌ Network/HTTP error fetching {url}: {e}")
    except ValueError as e:
        print(f"❌ Failed to parse JSON from {url}: {e}")
    return None


def get_mysql_eol() -> Optional[List[Dict[str, Any]]]:
    """
    Fetch MySQL EOL JSON data.

    Returns:
        list | None: List of MySQL version information dictionaries, or None on failure.
    """
    mysql_api = "https://endoflife.date/api/mysql.json"
    return fetch_eol_json(mysql_api)


def get_postgresql_eol() -> Optional[List[Dict[str, Any]]]:
    """
    Fetch PostgreSQL EOL JSON data.

    Returns:
        list | None: List of PostgreSQL version information dictionaries, or None on failure.
    """
    postgres_api = "https://endoflife.date/api/postgresql.json"
    return fetch_eol_json(postgres_api)


def transform_to_eol_dict(product_name: str, version_data_list: Optional[List[Dict[str, Any]]]) -> Dict[str, Dict[str, str]]:
    """
    Transforms a list of version dicts into simplified EOL dictionary format.

    Args:
        product_name (str): Name of the database product (e.g. "MySQL").
        version_data_list (list | None): List of dicts with keys like 'cycle', 'eol'.

    Returns:
        dict: {product_name: {version: eol_date, ...}}
    """
    result = {product_name: {}}
    if not version_data_list:
        return result  # Empty dict if fetching failed

    for version_data in version_data_list:
        cycle = version_data.get("cycle")
        eol = version_data.get("eol")
        if cycle and eol:
            result[product_name][cycle] = eol
    return result


# Example usage
def fetch_version_eol_data() -> Dict[str, Dict[str, str]]:
    mysql_eol = get_mysql_eol()
    postgres_eol = get_postgresql_eol()

    transformed_mysql_eol = transform_to_eol_dict("mysql", mysql_eol)
    transformed_postgres_eol = transform_to_eol_dict("postgres", postgres_eol)

    return {**transformed_mysql_eol, **transformed_postgres_eol}


# if __name__ == "__main__":
#     data = fetch_version_eol_data()
#     print(data)
