"""Jednorazowa zmiana usługi Cloud Run z jednego kontenera na trzy: waf, aplikacja, clamav.

Użycie w Cloud Shell:
    gcloud run services describe cyberhackerforum --region europe-west1 \\
        --format=json > service.json
    python3 deploy/migrate_to_sidecars.py service.json service-l7.json <obraz_waf>
    gcloud run services replace service-l7.json --region europe-west1

Skrypt nie wypisuje wartości zmiennych środowiskowych (mogą zawierać hasła).
Pliki service*.json zostają w Cloud Shell i nie trafiają do repozytorium.
"""

import json
import sys

CLAMAV_IMAGE = "docker.io/clamav/clamav:1.5"  # oficjalny obraz ClamAV z bazą sygnatur
# Aplikacja słucha na 0.0.0.0:8000 (a nie 127.0.0.1), bo sonda startowa Cloud Run łączy się
# przez adres instancji, nie przez localhost. Z internetu i tak dostępny jest tylko port
# kontenera wejściowego (WAF), więc port 8000 widać wyłącznie wewnątrz instancji.
APP_PORT = 8000
WAF_PORT = 8080


def tcp_probe(port):
    return {"tcpSocket": {"port": port}, "periodSeconds": 2, "failureThreshold": 30}


def migrate(service, waf_image):
    service.pop("status", None)
    meta = service["metadata"]
    for key in ("uid", "creationTimestamp", "generation", "selfLink", "resourceVersion"):
        meta.pop(key, None)

    template = service["spec"]["template"]
    template.setdefault("metadata", {}).pop("name", None)  # nowa rewizja dostanie nową nazwę
    annotations = template["metadata"].setdefault("annotations", {})
    containers = template["spec"]["containers"]

    if any(c.get("name") in ("waf", "clamav") for c in containers):
        sys.exit("Usługa ma już kontener waf/clamav - migracja była już wykonana.")
    if len(containers) != 1:
        sys.exit(f"Oczekiwano 1 kontenera, jest {len(containers)}. Przerywam.")

    app = containers[0]
    app.pop("ports", None)  # port publiczny przejmuje WAF
    env = [e for e in app.get("env", []) if e["name"] not in ("GUNICORN_BIND", "CLAMAV_HOST")]
    env += [
        {"name": "GUNICORN_BIND", "value": f"0.0.0.0:{APP_PORT}"},
        {"name": "CLAMAV_HOST", "value": "127.0.0.1"},
    ]
    app["env"] = env
    app["startupProbe"] = tcp_probe(APP_PORT)

    waf = {
        "name": "waf",
        "image": waf_image,
        "ports": [{"name": "http1", "containerPort": WAF_PORT}],
        "resources": {"limits": {"cpu": "1000m", "memory": "512Mi"}},
        "startupProbe": tcp_probe(WAF_PORT),
    }
    clamav = {
        "name": "clamav",
        "image": CLAMAV_IMAGE,
        # baza sygnatur ClamAV zajmuje ok. 1-1,5 GB pamięci
        "resources": {"limits": {"cpu": "1000m", "memory": "2Gi"}},
    }
    template["spec"]["containers"] = [waf, app, clamav]

    # WAF startuje dopiero, gdy aplikacja odpowiada (inaczej pierwsze żądania dostałyby 502)
    annotations["run.googleapis.com/container-dependencies"] = json.dumps({"waf": [app["name"]]})
    # CPU przydzielone cały czas: clamd ładuje bazę sygnatur i aktualizuje ją w tle
    annotations["run.googleapis.com/cpu-throttling"] = "false"
    annotations["run.googleapis.com/startup-cpu-boost"] = "true"
    annotations["run.googleapis.com/execution-environment"] = "gen2"
    # anty-DDoS / ochrona kosztów: najwyżej 3 instancje naraz
    annotations["autoscaling.knative.dev/maxScale"] = "3"
    return app["name"]


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    src, dst, waf_image = sys.argv[1:]
    with open(src, encoding="utf-8") as fh:
        service = json.load(fh)
    app_name = migrate(service, waf_image)
    with open(dst, "w", encoding="utf-8") as fh:
        json.dump(service, fh, indent=2)
    print(f"Zapisano {dst}. Kontenery: waf (port {WAF_PORT}) -> {app_name} -> clamav")
    print("Zmienne środowiskowe aplikacji zachowane (wartości nie są wypisywane).")


if __name__ == "__main__":
    main()
