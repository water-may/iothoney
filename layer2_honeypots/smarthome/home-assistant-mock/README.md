# Build workflow
- Edit the project
- Build it `docker compose up -d --build mock-ha`
- run the docker image from docker-compose

## OR
To view change while editing.
- uncomment the develop part in ../docker-compose.yml file in mock-ha.
- run with `docker compose up --watch`