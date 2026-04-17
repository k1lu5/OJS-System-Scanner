import requests

def detect_ojs(url):
    try:
        r = requests.get(url, timeout=5, verify=True)
        if "Open Journal Systems" in r.text:
            return "OJS Detected"
        return "Not OJS"
    except Exception as e:
        return f"Error: {str(e)}"
