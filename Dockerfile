FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir pymodbus==3.6.3

COPY app/ /app/

RUN chmod +x /app/start.sh

EXPOSE 502

CMD ["/app/start.sh"]
