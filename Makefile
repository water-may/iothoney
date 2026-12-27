.PHONY: setup up down test demo logs ps config clean

# The test environment lives in a named Conda environment. `conda run` is
# sensitive to a stale CONDA_SHLVL / CONDA_DEFAULT_ENV pair inherited from an
# outer shell: activation then fails and PATH keeps pointing at another
# interpreter. Clearing the three variables makes the activation deterministic
# while still running inside the iothoney environment.
CONDA_ENV ?= iothoney
CONDA_RUN = env -u CONDA_SHLVL -u CONDA_DEFAULT_ENV -u CONDA_PROMPT_MODIFIER conda run -n $(CONDA_ENV)

setup:
	./iothoney setup

up:
	docker compose up -d --build

down:
	docker compose down

config:
	docker compose config

logs:
	docker compose logs -f

ps:
	docker compose ps

test:
	$(CONDA_RUN) pytest tests/

demo:
	$(CONDA_RUN) python examples/simulate_attack.py

clean:
	docker compose down -v --remove-orphans
