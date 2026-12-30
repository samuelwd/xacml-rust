# Creates the schema file for the OCSF server.
FROM python:3.14-slim
RUN pip install --no-cache-dir ocsf-schema-compiler==1.1.1
ADD https://github.com/ocsf/ocsf-schema.git#1.10 /schema
RUN ocsf-schema-compiler /schema -b > /schema.json
