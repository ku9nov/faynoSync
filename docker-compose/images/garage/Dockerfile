FROM dxflrs/garage:v2.6.0@sha256:4b5a318fc9fe2fbec5d3af590eeafe05d83492e6411266fa0b9e215c20264013 AS garage

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

COPY --from=garage /garage /garage
COPY docker-compose/scripts/garage-entrypoint.sh /usr/local/bin/garage-entrypoint.sh

RUN ln -s /garage /usr/local/bin/garage \
    && chmod +x /garage /usr/local/bin/garage-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/garage-entrypoint.sh"]
