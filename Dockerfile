FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1
COPY . /app
EXPOSE 8000
CMD ["python", "server.py"]
