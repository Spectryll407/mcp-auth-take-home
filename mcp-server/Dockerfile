FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY hr_mcp ./hr_mcp
RUN useradd --create-home appuser
USER appuser
EXPOSE 8000
CMD ["uvicorn", "hr_mcp.app:build_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
