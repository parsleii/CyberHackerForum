# WAF (Web Application Firewall) przed aplikacją:
# nginx jako reverse proxy + ModSecurity v3 + OWASP Core Rule Set (CRS) 4.
# Oficjalny obraz projektu OWASP CRS, przypięty do konkretnej wersji i daty budowy.
FROM owasp/modsecurity-crs:4.31.0-nginx-202611300311

# limit żądań z jednego adresu IP (ochrona przed zalewaniem żądaniami i brute force)
COPY ratelimit.conf.template /etc/nginx/templates/conf.d/ratelimit.conf.template

# Konfiguracja przez zmienne środowiskowe obrazu:
# - BACKEND: aplikacja w tym samym Cloud Run, dostępna tylko przez localhost
# - MODSEC_RULE_ENGINE=on: tryb blokowania (nie tylko wykrywania)
# - BLOCKING_PARANOIA=1: najniższy poziom paranoi, najmniej fałszywych alarmów
# - ANOMALY_INBOUND=5: żądanie jest blokowane, gdy suma punktów z reguł >= 5
#   (jedna reguła krytyczna, np. SQL injection, daje 5 punktów)
# - REAL_IP_*: prawdziwy adres klienta to ostatni wpis w X-Forwarded-For,
#   dopisywany przez infrastrukturę Google (klient może dopisać tylko wpisy przed nim)
# - SERVER_HEADER="": odpowiedzi nie zdradzają, jaki serwer stoi przed aplikacją
ENV BACKEND=http://127.0.0.1:8000 \
    PORT=8080 \
    MODSEC_RULE_ENGINE=on \
    BLOCKING_PARANOIA=1 \
    ANOMALY_INBOUND=5 \
    ANOMALY_OUTBOUND=4 \
    REAL_IP_HEADER=X-Forwarded-For \
    REAL_IP_RECURSIVE=off \
    SET_REAL_IP_FROM=0.0.0.0/0 \
    SERVER_HEADER=""

# obraz bazowy już działa jako nginx; jawne USER dla czytelności i dla Trivy
USER nginx
