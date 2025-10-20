def bytes_to_str(obj):
    if isinstance(obj, bytes):
        return obj.decode("utf-8")
    return obj

# Convert all bytes in dict recursively
def make_serializable(d):
    if isinstance(d, dict):
        return {k: make_serializable(v) for k, v in d.items()}
    elif isinstance(d, list):
        return [make_serializable(x) for x in d]
    elif isinstance(d, bytes):
        return d.decode("utf-8")
    else:
        return d