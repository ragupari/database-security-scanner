import requests

def fetch_eol_json(url: str) -> list:
    """
    Fetch JSON data from the provided URL.

    Args:
        url (str): The API endpoint URL.

    Returns:
        list: Parsed JSON response as a list of version dicts.
    """
    response = requests.get(url)
    response.raise_for_status()
    return response.json()

def get_mysql_eol() -> list:
    """
    Fetch MySQL EOL JSON data.

    Returns:
        list: List of MySQL version information dictionaries.
    """
    mysql_api = "https://endoflife.date/api/mysql.json"
    return fetch_eol_json(mysql_api)

def get_postgresql_eol() -> list:
    """
    Fetch PostgreSQL EOL JSON data.

    Returns:
        list: List of PostgreSQL version information dictionaries.
    """
    postgres_api = "https://endoflife.date/api/postgresql.json"
    return fetch_eol_json(postgres_api)

def transform_to_eol_dict(product_name: str, version_data_list: list) -> dict:
    """
    Transforms a list of version dicts into simplified EOL dictionary format.

    Args:
        product_name (str): Name of the database product (e.g. "MySQL").
        version_data_list (list): List of dicts with keys like 'cycle', 'eol'.

    Returns:
        dict: {product_name: {version: eol_date, ...}}
    """
    result = {product_name: {}}
    for version_data in version_data_list:
        cycle = version_data.get("cycle")
        eol = version_data.get("eol")
        if cycle and eol:
            result[product_name][cycle] = eol
    return result

# Example usage
def fetch_version_eol_data():
    mysql_eol = get_mysql_eol()
    postgres_eol = get_postgresql_eol()

    transformed_mysql_eol = transform_to_eol_dict("mysql", mysql_eol)
    transformed_postgres_eol = transform_to_eol_dict("postgres", postgres_eol)

    return {**transformed_mysql_eol, **transformed_postgres_eol}
