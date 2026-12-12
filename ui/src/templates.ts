// Commands are resolved from the actual artifact by the supervisor.
export const TEMPLATES = [
  {"id": "node-http", "language": "JavaScript", "framework": "Node.js HTTP", "build": "npm ci && npm run build, if the server is compiled.", "services": [{"name": "web"}]},
  {"id": "nest", "language": "JavaScript", "framework": "NestJS", "build": "npm ci && npm run build.", "services": [{"name": "web"}]},
  {"id": "next", "language": "JavaScript", "framework": "Next.js", "build": "npm ci && npm run build.", "services": [{"name": "web"}]},
  {"id": "nuxt", "language": "JavaScript", "framework": "Nuxt", "build": "npm ci && npm run build.", "services": [{"name": "web"}]},
  {"id": "remix", "language": "JavaScript", "framework": "Remix / React Router", "build": "npm ci && npm run build.", "services": [{"name": "web"}]},
  {"id": "sveltekit", "language": "JavaScript", "framework": "SvelteKit", "build": "npm ci && npm run build, with @sveltejs/adapter-node.", "services": [{"name": "web"}]},
  {"id": "astro", "language": "JavaScript", "framework": "Astro", "build": "npm ci && npm run build. The Node adapter mode must be standalone.", "services": [{"name": "web"}]},
  {"id": "deno", "language": "JavaScript", "framework": "Deno", "build": "No compile step unless you ship deno compile output. The program must read PORT.", "services": [{"name": "web"}]},
  {"id": "bun", "language": "JavaScript", "framework": "Bun", "build": "bun install && bun build ./src/index.ts --outfile=dist/index.js --target=bun.", "services": [{"name": "web"}]},
  {"id": "django", "language": "Python", "framework": "Django", "build": "python3 -m pip install -r requirements.txt, then manage.py collectstatic --noinput. Apply schema changes separately.", "services": [{"name": "web"}]},
  {"id": "fastapi", "language": "Python", "framework": "FastAPI", "build": "python3 -m pip install -r requirements.txt.", "services": [{"name": "web"}]},
  {"id": "flask", "language": "Python", "framework": "Flask", "build": "python3 -m pip install -r requirements.txt.", "services": [{"name": "web"}]},
  {"id": "rails", "language": "Ruby", "framework": "Rails", "build": "bundle install, then RAILS_ENV=production bundle exec rails assets:precompile. Apply schema changes separately.", "services": [{"name": "web"}, {"name": "worker"}]},
  {"id": "go", "language": "Go", "framework": "Go HTTP", "build": "go build -trimpath -ldflags \"-s -w\" -o app ./cmd/server", "services": [{"name": "web"}]},
  {"id": "rust", "language": "Rust", "framework": "Rust (Axum, Actix, Rocket)", "build": "cargo build --release. The binary name is the package name.", "services": [{"name": "web"}]},
  {"id": "spring", "language": "Java", "framework": "Spring Boot", "build": "./mvnw -DskipTests package, or the Gradle bootJar task.", "services": [{"name": "web"}]},
  {"id": "quarkus", "language": "Java", "framework": "Quarkus", "build": "./mvnw -DskipTests package. The jar is target/quarkus-app/quarkus-run.jar.", "services": [{"name": "web"}]},
  {"id": "dotnet", "language": "C#", "framework": "ASP.NET Core", "build": "dotnet publish -c Release -o out.", "services": [{"name": "web"}]},
  {"id": "laravel", "language": "PHP", "framework": "Laravel", "build": "composer install --no-dev --optimize-autoloader, then cache configuration and routes. Apply schema changes separately.", "services": [{"name": "web"}, {"name": "worker"}, {"name": "schedule"}]},
  {"id": "phoenix", "language": "Elixir", "framework": "Phoenix", "build": "MIX_ENV=prod mix deps.get --only prod && MIX_ENV=prod mix compile && MIX_ENV=prod mix release. Supply SECRET_KEY_BASE and DATABASE_URL through the runtime environment.", "services": [{"name": "web"}]},
];

export function languages() {
  return [...new Set(TEMPLATES.map((item) => item.language))];
}
