# The Linux side of the measurement: the package versions it was made with. See README.md.
FROM python:3.14.8-slim
COPY results/packages.txt /tmp/packages.txt
RUN pip install --no-cache-dir -r /tmp/packages.txt
