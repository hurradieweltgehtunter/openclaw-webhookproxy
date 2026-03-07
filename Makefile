.PHONY: up down logs build clean

# Start the webhook proxy (build + run)
up: build
	@docker rm -f webhook-proxy 2>/dev/null || true
	docker run -d \
		--name webhook-proxy \
		--restart unless-stopped \
		-p $${PORT:-3000}:$${PORT:-3000} \
		--env-file .env \
		-v webhook-proxy-data:/app/data \
		webhook-proxy
	@echo "Webhook proxy running on http://localhost:$${PORT:-3000}"
	@echo "Health check: curl http://localhost:$${PORT:-3000}/health"

# Build the Docker image
build:
	docker build -t webhook-proxy .

# Stop and remove the container
down:
	docker rm -f webhook-proxy 2>/dev/null || true
	@echo "Webhook proxy stopped"

# Show container logs
logs:
	docker logs -f webhook-proxy

# Full cleanup (container + image + volume)
clean: down
	docker rmi webhook-proxy 2>/dev/null || true
	docker volume rm webhook-proxy-data 2>/dev/null || true
	@echo "Cleaned up"
