.PHONY: up down test demo logs ps config clean

up:
	docker compose up -d

down:
	docker compose down

config:
	docker compose config

logs:
	docker compose logs -f

ps:
	docker compose ps

test:
	conda run -n iothoney pytest tests/

demo:
	python3 examples/simulate_attack.py

clean:
	docker compose down -v --remove-orphans
