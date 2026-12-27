FROM python:3.12-slim AS build
WORKDIR /opt/lab
ENV POETRY_VIRTUALENVS_IN_PROJECT=true PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m pip install --no-cache-dir poetry==2.5.3
COPY pyproject.toml poetry.lock README.md ./
COPY src/ src/
RUN poetry install --only main --no-interaction

FROM python:3.12-slim
WORKDIR /opt/lab
COPY --from=build /opt/lab/.venv /opt/lab/.venv
COPY --from=build /opt/lab/src /opt/lab/src
ENV PATH="/opt/lab/.venv/bin:${PATH}" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
CMD ["lab-report"]
