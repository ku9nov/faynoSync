FROM dxflrs/garage:v2.6.0@sha256:4b5a318fc9fe2fbec5d3af590eeafe05d83492e6411266fa0b9e215c20264013 AS garage

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

COPY --from=garage /garage /garage
COPY docker-compose/scripts/garage-entrypoint.sh /usr/local/bin/garage-entrypoint.sh

RUN ln -s /garage /usr/local/bin/garage \
    && chmod +x /garage /usr/local/bin/garage-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/garage-entrypoint.sh"]
