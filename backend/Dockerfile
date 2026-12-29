FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install the exact application dependencies, including pwdlib[argon2].
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && python -c "from pwdlib import PasswordHash; PasswordHash.recommended()" \
    && python -m pip check

# Use an unprivileged runtime account.
RUN groupadd --system --gid 10001 cloudsentinel \
    && useradd --system --uid 10001 --gid cloudsentinel --create-home cloudsentinel

COPY --chown=cloudsentinel:cloudsentinel backend/app ./app
COPY --chown=cloudsentinel:cloudsentinel backend/migrations ./migrations
COPY --chown=cloudsentinel:cloudsentinel backend/alembic.ini ./

COPY sample_data/*.json /sample_data/
USER cloudsentinel

EXPOSE 8000

# Apply the project's actual migrations before starting the API.
# The trusted proxy is the frontend container's fixed address in docker-compose.yml.
CMD ["sh", "-c", "if [ -z \"$AWS_ACCESS_KEY_ID\" ] || [ -z \"$AWS_SECRET_ACCESS_KEY\" ]; then unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY; fi; if [ \"$MIGRATIONS_EXTERNAL\" != true ]; then alembic upgrade head || exit 1; fi; exec python -m app.serve"]
