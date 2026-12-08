import type { ExecMode, Kind, ServiceSpec } from "./api";

export type TemplateService = {
  name: string;
  kind: Kind;
  script: string;
  args: string[];
  /** Path inside the app directory. Empty means the directory itself. */
  cwd: string;
  env: Record<string, string>;
  instances: ServiceSpec["instances"];
  execMode: ExecMode;
  maxMemory: string;
  killTimeoutMs: number;
  schedule: string;
  summary: string;
};

export type FrameworkTemplate = {
  id: string;
  language: string;
  framework: string;
  summary: string;
  /** One-time release step. Pinghub does not run this. */
  build: string;
  services: TemplateService[];
};

const stopped = {
  autorestart: true,
  minUptimeMs: 5000,
  maxRestarts: 16,
  restartDelayMs: 2000,
  expBackoff: true,
  cronRestart: "",
  watch: false,
  watchPaths: [] as string[],
  ignoreWatch: [] as string[],
  autostart: true,
  desired: "stopped" as const,
  mergeLogs: true,
  timePrefix: true,
  filterEnv: [] as string[],
  incrementVar: "",
  waitReady: false,
  listenTimeoutMs: 8000,
  outLog: "",
  errorLog: "",
  interpreter: "",
  interpreterArgs: [] as string[],
  envName: "",
  envs: {} as Record<string, Record<string, string>>,
};

function proc(input: TemplateService): TemplateService {
  return input;
}

function spec(service: TemplateService, cwd: string): ServiceSpec {
  return {
    ...stopped,
    kind: service.kind,
    script: service.script,
    args: service.args,
    cwd: joinCwd(cwd, service.cwd),
    env: service.env,
    instances: service.instances,
    execMode: service.execMode,
    maxMemory: service.maxMemory,
    killTimeoutMs: service.killTimeoutMs,
    schedule: service.schedule,
    autorestart: service.kind !== "cron",
  };
}

export function templateSpec(service: TemplateService, cwd: string): ServiceSpec {
  return spec(service, cwd);
}

export function joinCwd(root: string, extra: string) {
  const base = root.trim().replace(/[\\/]+$/, "");
  const rest = extra.trim().replace(/^[\\/]+/, "");
  if (!rest) return base;
  const slash = base.includes("\\") ? "\\" : "/";
  return `${base}${slash}${rest}`;
}

export const TEMPLATES: FrameworkTemplate[] = [
  {
    id: "node-http",
    language: "JavaScript",
    framework: "Node.js HTTP",
    summary: "One Node process. It must read PORT and bind every interface.",
    build: "npm ci && npm run build, if the server is compiled.",
    services: [proc({
      name: "web", kind: "backend", script: "node", args: ["dist/server.js"], cwd: "",
      env: { NODE_ENV: "production", HOST: "0.0.0.0", PORT: "3000" },
      instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 10000, schedule: "",
      summary: "node dist/server.js. Add instances only after the app derives its port from PINGHUB_INSTANCE.",
    })],
  },
  {
    id: "express",
    language: "JavaScript",
    framework: "Express",
    summary: "Express in production. No nodemon.",
    build: "npm ci. Compile TypeScript first if the entry is dist/server.js.",
    services: [proc({
      name: "web", kind: "backend", script: "node", args: ["dist/server.js"], cwd: "",
      env: { NODE_ENV: "production", HOST: "0.0.0.0", PORT: "3000" },
      instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 10000, schedule: "",
      summary: "The app should call app.listen(process.env.PORT, process.env.HOST).",
    })],
  },
  {
    id: "fastify",
    language: "JavaScript",
    framework: "Fastify",
    summary: "Fastify listens on HOST and PORT.",
    build: "npm ci && npm run build.",
    services: [proc({
      name: "web", kind: "backend", script: "node", args: ["dist/server.js"], cwd: "",
      env: { NODE_ENV: "production", HOST: "0.0.0.0", PORT: "3000" },
      instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 10000, schedule: "",
      summary: "Use fastify.listen({ host: process.env.HOST, port: Number(process.env.PORT) }).",
    })],
  },
  {
    id: "nest",
    language: "JavaScript",
    framework: "NestJS",
    summary: "Compiled Nest entry. The dev watcher is not the production process.",
    build: "npm ci && npm run build.",
    services: [proc({
      name: "web", kind: "backend", script: "node", args: ["dist/main.js"], cwd: "",
      env: { NODE_ENV: "production", HOST: "0.0.0.0", PORT: "3000" },
      instances: 1, execMode: "fork", maxMemory: "768M", killTimeoutMs: 15000, schedule: "",
      summary: "main.ts must listen on 0.0.0.0 and enable shutdown hooks so SIGINT can close the app.",
    })],
  },
  {
    id: "next",
    language: "JavaScript",
    framework: "Next.js",
    summary: "next start after a production build.",
    build: "npm ci && npm run build.",
    services: [proc({
      name: "web", kind: "frontend", script: "npm", args: ["run", "start", "--", "-H", "0.0.0.0", "-p", "3000"], cwd: "",
      env: { NODE_ENV: "production" },
      instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 15000, schedule: "",
      summary: "package.json start must be next start. One process owns the port.",
    })],
  },
  {
    id: "nuxt",
    language: "JavaScript",
    framework: "Nuxt",
    summary: "Nitro output. nuxt dev is not used.",
    build: "npm ci && npm run build.",
    services: [proc({
      name: "web", kind: "frontend", script: "node", args: [".output/server/index.mjs"], cwd: "",
      env: { NODE_ENV: "production", NITRO_HOST: "0.0.0.0", NITRO_PORT: "3000" },
      instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 15000, schedule: "",
      summary: "This is the server Nitro writes to .output.",
    })],
  },
  {
    id: "remix",
    language: "JavaScript",
    framework: "Remix / React Router",
    summary: "The production server script in package.json.",
    build: "npm ci && npm run build.",
    services: [proc({
      name: "web", kind: "frontend", script: "npm", args: ["run", "start"], cwd: "",
      env: { NODE_ENV: "production", HOST: "0.0.0.0", PORT: "3000" },
      instances: 1, execMode: "fork", maxMemory: "768M", killTimeoutMs: 15000, schedule: "",
      summary: "start must be remix-serve or react-router-serve, not the dev server.",
    })],
  },
  {
    id: "sveltekit",
    language: "JavaScript",
    framework: "SvelteKit",
    summary: "adapter-node standalone server.",
    build: "npm ci && npm run build, with @sveltejs/adapter-node.",
    services: [proc({
      name: "web", kind: "frontend", script: "node", args: ["build/index.js"], cwd: "",
      env: { NODE_ENV: "production", HOST: "0.0.0.0", PORT: "3000", ORIGIN: "https://example.com" },
      instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 10000, schedule: "",
      summary: "Set ORIGIN to the public site URL before starting.",
    })],
  },
  {
    id: "astro",
    language: "JavaScript",
    framework: "Astro",
    summary: "Astro Node adapter in standalone mode.",
    build: "npm ci && npm run build. The Node adapter mode must be standalone.",
    services: [proc({
      name: "web", kind: "frontend", script: "node", args: ["./dist/server/entry.mjs"], cwd: "",
      env: { HOST: "0.0.0.0", PORT: "4321" },
      instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 10000, schedule: "",
      summary: "A static Astro site has no server process. Use the file host for that.",
    })],
  },
  {
    id: "deno",
    language: "JavaScript",
    framework: "Deno",
    summary: "Deno with network and environment permission only.",
    build: "No compile step unless you ship deno compile output. The program must read PORT.",
    services: [proc({
      name: "web", kind: "backend", script: "deno", args: ["run", "--allow-net", "--allow-env", "main.ts"], cwd: "",
      env: { PORT: "8000" },
      instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 10000, schedule: "",
      summary: "Bind 0.0.0.0. Do not pass -A.",
    })],
  },
  {
    id: "bun",
    language: "JavaScript",
    framework: "Bun",
    summary: "Built Bun bundle.",
    build: "bun install && bun build ./src/index.ts --outfile=dist/index.js --target=bun.",
    services: [proc({
      name: "web", kind: "backend", script: "bun", args: ["dist/index.js"], cwd: "",
      env: { NODE_ENV: "production", HOST: "0.0.0.0", PORT: "3000" },
      instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 10000, schedule: "",
      summary: "The server reads HOST and PORT.",
    })],
  },
  {
    id: "django",
    language: "Python",
    framework: "Django",
    summary: "gunicorn for HTTP, Celery for jobs. runserver is not included.",
    build: "python3 -m pip install -r requirements.txt, then manage.py migrate and collectstatic --noinput.",
    services: [
      proc({
        name: "web", kind: "backend", script: "python3",
        args: ["-m", "gunicorn", "app.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "2", "--timeout", "30", "--graceful-timeout", "20", "--max-requests", "1000", "--max-requests-jitter", "100", "--access-logfile", "-", "--error-logfile", "-"],
        cwd: "", env: { DJANGO_SETTINGS_MODULE: "app.settings", PYTHONUNBUFFERED: "1" },
        instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 25000, schedule: "",
        summary: "Change app.wsgi to your package. gunicorn owns the workers, so Pinghub stays at one process. On a dedicated box, raise --workers toward 2×CPU+1.",
      }),
      proc({
        name: "worker", kind: "worker", script: "python3",
        args: ["-m", "celery", "-A", "app", "worker", "--loglevel=INFO", "--concurrency", "2"],
        cwd: "", env: { DJANGO_SETTINGS_MODULE: "app.settings", PYTHONUNBUFFERED: "1" },
        instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 30000, schedule: "",
        summary: "Set the broker in Django settings. One Celery process; concurrency is inside it.",
      }),
      proc({
        name: "beat", kind: "worker", script: "python3",
        args: ["-m", "celery", "-A", "app", "beat", "--loglevel=INFO"],
        cwd: "", env: { DJANGO_SETTINGS_MODULE: "app.settings", PYTHONUNBUFFERED: "1" },
        instances: 1, execMode: "fork", maxMemory: "256M", killTimeoutMs: 15000, schedule: "",
        summary: "Only one beat process. Do not scale it.",
      }),
    ],
  },
  {
    id: "fastapi",
    language: "Python",
    framework: "FastAPI",
    summary: "uvicorn with its own workers, behind the proxy.",
    build: "python3 -m pip install -r requirements.txt.",
    services: [proc({
      name: "web", kind: "backend", script: "python3",
      args: ["-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2", "--proxy-headers", "--forwarded-allow-ips", "*"],
      cwd: "", env: { PYTHONUNBUFFERED: "1" },
      instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 20000, schedule: "",
      summary: "No --reload. Change app.main:app to your module. Keep Pinghub instances at 1.",
    })],
  },
  {
    id: "flask",
    language: "Python",
    framework: "Flask",
    summary: "gunicorn serving the Flask app object.",
    build: "python3 -m pip install -r requirements.txt.",
    services: [proc({
      name: "web", kind: "backend", script: "python3",
      args: ["-m", "gunicorn", "app:app", "--bind", "0.0.0.0:8000", "--workers", "2", "--timeout", "30", "--graceful-timeout", "20", "--access-logfile", "-", "--error-logfile", "-"],
      cwd: "", env: { PYTHONUNBUFFERED: "1" },
      instances: 1, execMode: "fork", maxMemory: "768M", killTimeoutMs: 25000, schedule: "",
      summary: "app:app is module:variable. Do not use flask run.",
    })],
  },
  {
    id: "rails",
    language: "Ruby",
    framework: "Rails",
    summary: "Puma in production, plus Sidekiq.",
    build: "bundle install, then RAILS_ENV=production bundle exec rails assets:precompile and db:migrate.",
    services: [
      proc({
        name: "web", kind: "backend", script: "bundle",
        args: ["exec", "puma", "-e", "production", "-b", "tcp://0.0.0.0:3000"],
        cwd: "", env: { RAILS_ENV: "production", RAILS_LOG_TO_STDOUT: "true", RAILS_SERVE_STATIC_FILES: "true", WEB_CONCURRENCY: "2" },
        instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 30000, schedule: "",
        summary: "Puma workers come from WEB_CONCURRENCY. Leave Pinghub instances at 1.",
      }),
      proc({
        name: "worker", kind: "worker", script: "bundle",
        args: ["exec", "sidekiq", "-e", "production"],
        cwd: "", env: { RAILS_ENV: "production", RAILS_LOG_TO_STDOUT: "true" },
        instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 30000, schedule: "",
        summary: "Sidekiq needs Redis. Do not run a second Sidekiq unless the queues are split.",
      }),
    ],
  },
  {
    id: "sinatra",
    language: "Ruby",
    framework: "Sinatra",
    summary: "Puma with config.ru.",
    build: "bundle install.",
    services: [proc({
      name: "web", kind: "backend", script: "bundle",
      args: ["exec", "puma", "-e", "production", "-b", "tcp://0.0.0.0:3000", "config.ru"],
      cwd: "", env: { RACK_ENV: "production" },
      instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 20000, schedule: "",
      summary: "config.ru must expose the Sinatra app.",
    })],
  },
  {
    id: "go",
    language: "Go",
    framework: "Go HTTP",
    summary: "A release binary. go run is the dev loop.",
    build: "go build -trimpath -ldflags \"-s -w\" -o app ./cmd/server",
    services: [proc({
      name: "web", kind: "backend", script: "app", args: [], cwd: "",
      env: { PORT: "8080" },
      instances: 1, execMode: "fork", maxMemory: "256M", killTimeoutMs: 15000, schedule: "",
      summary: "On Windows the file is app.exe. The program should listen on :8080 or on PORT, and shut down on SIGINT.",
    })],
  },
  {
    id: "rust",
    language: "Rust",
    framework: "Rust (Axum, Actix, Rocket)",
    summary: "A cargo release binary. The framework's own runtime does the threading.",
    build: "cargo build --release. The binary name is the package name.",
    services: [proc({
      name: "web", kind: "backend", script: "app", args: [], cwd: "target/release",
      env: { PORT: "8080", RUST_LOG: "info" },
      instances: 1, execMode: "fork", maxMemory: "256M", killTimeoutMs: 15000, schedule: "",
      summary: "Rename app to the package name. On Windows add .exe. Bind 0.0.0.0 and handle SIGINT.",
    })],
  },
  {
    id: "spring",
    language: "Java",
    framework: "Spring Boot",
    summary: "An executable jar with a bounded heap and graceful shutdown.",
    build: "./mvnw -DskipTests package, or the Gradle bootJar task.",
    services: [proc({
      name: "web", kind: "backend", script: "java",
      args: ["-Xms256m", "-Xmx512m", "-jar", "app.jar"],
      cwd: "", env: { SPRING_PROFILES_ACTIVE: "prod", SERVER_ADDRESS: "0.0.0.0", SERVER_PORT: "8080", SERVER_SHUTDOWN: "graceful", SPRING_LIFECYCLE_TIMEOUT_PER_SHUTDOWN_PHASE: "20s" },
      instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 30000, schedule: "",
      summary: "Point -jar at the built jar. One JVM; do not also scale Pinghub instances.",
    })],
  },
  {
    id: "quarkus",
    language: "Java",
    framework: "Quarkus",
    summary: "Quarkus fast-jar.",
    build: "./mvnw -DskipTests package. The jar is target/quarkus-app/quarkus-run.jar.",
    services: [proc({
      name: "web", kind: "backend", script: "java",
      args: ["-Xms128m", "-Xmx512m", "-jar", "quarkus-run.jar"],
      cwd: "target/quarkus-app", env: { QUARKUS_HTTP_HOST: "0.0.0.0", QUARKUS_HTTP_PORT: "8080", QUARKUS_PROFILE: "prod" },
      instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 20000, schedule: "",
      summary: "Run from the quarkus-app directory so the lib folder stays beside the jar.",
    })],
  },
  {
    id: "micronaut",
    language: "Java",
    framework: "Micronaut",
    summary: "Micronaut runnable jar.",
    build: "./mvnw -DskipTests package.",
    services: [proc({
      name: "web", kind: "backend", script: "java",
      args: ["-Xms128m", "-Xmx512m", "-jar", "app.jar"],
      cwd: "", env: { MICRONAUT_SERVER_HOST: "0.0.0.0", MICRONAUT_SERVER_PORT: "8080", MICRONAUT_ENVIRONMENTS: "prod" },
      instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 25000, schedule: "",
      summary: "Rename app.jar to the built jar.",
    })],
  },
  {
    id: "dotnet",
    language: "C#",
    framework: "ASP.NET Core",
    summary: "A published DLL. dotnet run is the dev command.",
    build: "dotnet publish -c Release -o out.",
    services: [proc({
      name: "web", kind: "backend", script: "dotnet", args: ["App.dll"], cwd: "out",
      env: { ASPNETCORE_ENVIRONMENT: "Production", ASPNETCORE_URLS: "http://0.0.0.0:8080", DOTNET_READYTORUN: "1" },
      instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 30000, schedule: "",
      summary: "Rename App.dll to the published assembly. Kestrel reads ASPNETCORE_URLS.",
    })],
  },
  {
    id: "laravel",
    language: "PHP",
    framework: "Laravel",
    summary: "Octane on FrankenPHP, a queue worker, and the scheduler.",
    build: "composer install --no-dev --optimize-autoloader, then php artisan migrate --force, config:cache, and route:cache.",
    services: [
      proc({
        name: "web", kind: "backend", script: "php",
        args: ["artisan", "octane:start", "--server=frankenphp", "--host=0.0.0.0", "--port=8000"],
        cwd: "", env: { APP_ENV: "production", APP_DEBUG: "false" },
        instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 20000, schedule: "",
        summary: "Without Octane, use php-fpm --nodaemonize and point a Pinghub router at its listen socket or port.",
      }),
      proc({
        name: "worker", kind: "worker", script: "php",
        args: ["artisan", "queue:work", "--sleep=1", "--tries=3", "--max-time=3600"],
        cwd: "", env: { APP_ENV: "production", APP_DEBUG: "false" },
        instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 30000, schedule: "",
        summary: "max-time recycles the worker each hour. Autorestart brings it back.",
      }),
      proc({
        name: "schedule", kind: "cron", script: "php", args: ["artisan", "schedule:run"], cwd: "",
        env: { APP_ENV: "production", APP_DEBUG: "false" },
        instances: 1, execMode: "fork", maxMemory: "256M", killTimeoutMs: 60000, schedule: "* * * * *",
        summary: "Laravel's scheduler is a one-minute command that exits. A later minute is skipped while it is still running.",
      }),
    ],
  },
  {
    id: "symfony",
    language: "PHP",
    framework: "Symfony",
    summary: "php-fpm in the foreground, plus a Messenger consumer.",
    build: "composer install --no-dev --optimize-autoloader, then php bin/console cache:warmup --env=prod.",
    services: [
      proc({
        name: "web", kind: "backend", script: "php-fpm", args: ["--nodaemonize"], cwd: "",
        env: { APP_ENV: "prod" },
        instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 20000, schedule: "",
        summary: "The pool must listen on a port or socket the Pinghub router can reach. The binary may be php-fpm8.3.",
      }),
      proc({
        name: "worker", kind: "worker", script: "php",
        args: ["bin/console", "messenger:consume", "async", "--time-limit=3600", "--memory-limit=256M", "--env=prod"],
        cwd: "", env: { APP_ENV: "prod" },
        instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 30000, schedule: "",
        summary: "Change async to the transport name. One consumer unless you shard transports.",
      }),
    ],
  },
  {
    id: "php-fpm",
    language: "PHP",
    framework: "PHP-FPM",
    summary: "Generic PHP in the foreground. It does not daemonize.",
    build: "Install the app dependencies and point the pool at its socket or port.",
    services: [proc({
      name: "web", kind: "backend", script: "php-fpm", args: ["--nodaemonize"], cwd: "",
      env: {}, instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 20000, schedule: "",
      summary: "Do not start a second system php-fpm on the same listen address.",
    })],
  },
  {
    id: "phoenix",
    language: "Elixir",
    framework: "Phoenix",
    summary: "A mix release. mix phx.server is the dev server.",
    build: "MIX_ENV=prod mix deps.get --only prod && MIX_ENV=prod mix compile && MIX_ENV=prod mix release.",
    services: [proc({
      name: "web", kind: "backend", script: "bin/server", args: [], cwd: "_build/prod/rel/app",
      env: { PHX_SERVER: "true", PORT: "4000" },
      instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 30000, schedule: "",
      summary: "Replace app with the release name. Set SECRET_KEY_BASE and DATABASE_URL before Start. The BEAM owns its schedulers, so keep one instance.",
    })],
  },
  {
    id: "clojure",
    language: "Clojure",
    framework: "Clojure",
    summary: "An uberjar on the JVM.",
    build: "clojure -T:build uber, or lein uberjar.",
    services: [proc({
      name: "web", kind: "backend", script: "java",
      args: ["-Xms128m", "-Xmx512m", "-jar", "app.jar"],
      cwd: "", env: { PORT: "8080" },
      instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 30000, schedule: "",
      summary: "The jar's main must bind 0.0.0.0 and read PORT.",
    })],
  },
  {
    id: "play",
    language: "Scala",
    framework: "Play",
    summary: "A Play production distribution.",
    build: "sbt stage, or the dist script from sbt-native-packager.",
    services: [proc({
      name: "web", kind: "backend", script: "bin/app",
      args: ["-Dhttp.port=9000", "-Dplay.server.http.address=0.0.0.0"],
      cwd: "", env: {},
      instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 30000, schedule: "",
      summary: "Set the application secret in the environment before Start. On Windows the launcher is bin/app.bat.",
    })],
  },
  {
    id: "vapor",
    language: "Swift",
    framework: "Vapor",
    summary: "A release binary, not swift run.",
    build: "swift build -c release.",
    services: [proc({
      name: "web", kind: "backend", script: "App",
      args: ["serve", "--hostname", "0.0.0.0", "--port", "8080"],
      cwd: ".build/release", env: {},
      instances: 1, execMode: "fork", maxMemory: "256M", killTimeoutMs: 15000, schedule: "",
      summary: "The executable name matches the package. Linux is the usual server target.",
    })],
  },
  {
    id: "dart",
    language: "Dart",
    framework: "Dart",
    summary: "An AOT executable for a shelf or Dart Frog server.",
    build: "dart compile exe bin/server.dart -o bin/server",
    services: [proc({
      name: "web", kind: "backend", script: "bin/server", args: [], cwd: "",
      env: { PORT: "8080" },
      instances: 1, execMode: "fork", maxMemory: "256M", killTimeoutMs: 10000, schedule: "",
      summary: "On Windows the file is bin/server.exe. The program binds 0.0.0.0 and reads PORT.",
    })],
  },
  {
    id: "crystal",
    language: "Crystal",
    framework: "Crystal",
    summary: "A release binary for Kemal, Lucky, or Amber.",
    build: "crystal build src/server.cr --release -o app",
    services: [proc({
      name: "web", kind: "backend", script: "app", args: [], cwd: "",
      env: { PORT: "8080" },
      instances: 1, execMode: "fork", maxMemory: "256M", killTimeoutMs: 10000, schedule: "",
      summary: "Bind 0.0.0.0. Crystal's preview MT runtime is still one OS process here.",
    })],
  },
  {
    id: "haskell",
    language: "Haskell",
    framework: "Haskell Warp",
    summary: "A built server executable.",
    build: "cabal build, then copy the executable to ./server. Or stack build and use the installed binary.",
    services: [proc({
      name: "web", kind: "backend", script: "server", args: [], cwd: "",
      env: { PORT: "8080" },
      instances: 1, execMode: "fork", maxMemory: "256M", killTimeoutMs: 15000, schedule: "",
      summary: "Warp should use runSettings with the port and the Host \"*\" interface.",
    })],
  },
  {
    id: "ocaml",
    language: "OCaml",
    framework: "OCaml (Dream, Opium)",
    summary: "A dune executable.",
    build: "dune build --release.",
    services: [proc({
      name: "web", kind: "backend", script: "main.exe", args: [], cwd: "_build/default/bin",
      env: { PORT: "8080" },
      instances: 1, execMode: "fork", maxMemory: "256M", killTimeoutMs: 10000, schedule: "",
      summary: "Change the path if the executable name differs. Bind 0.0.0.0.",
    })],
  },
  {
    id: "perl",
    language: "Perl",
    framework: "Mojolicious",
    summary: "prefork stays in the foreground. hypnotoad daemonizes and fights the supervisor.",
    build: "cpanm --installdeps .",
    services: [proc({
      name: "web", kind: "backend", script: "perl",
      args: ["script/myapp", "prefork", "-m", "production", "-l", "http://*:3000", "-w", "2"],
      cwd: "", env: {},
      instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 20000, schedule: "",
      summary: "Rename script/myapp. -w is the worker count inside that one process.",
    })],
  },
  {
    id: "r-plumber",
    language: "R",
    framework: "Plumber",
    summary: "plumber in the foreground.",
    build: "Rscript -e \"install.packages('plumber')\" or restore renv.",
    services: [proc({
      name: "web", kind: "backend", script: "Rscript",
      args: ["-e", "plumber::plumb('plumber.R')$run(host='0.0.0.0', port=8000)"],
      cwd: "", env: {},
      instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 15000, schedule: "",
      summary: "plumber.R must define the API. One R process.",
    })],
  },
  {
    id: "julia",
    language: "Julia",
    framework: "Julia",
    summary: "A project script that stays in the foreground.",
    build: "julia --project=. -e \"using Pkg; Pkg.instantiate()\"",
    services: [proc({
      name: "web", kind: "backend", script: "julia",
      args: ["--project=.", "--optimize=2", "server.jl"],
      cwd: "", env: { PORT: "8000" },
      instances: 1, execMode: "fork", maxMemory: "1G", killTimeoutMs: 20000, schedule: "",
      summary: "server.jl must bind 0.0.0.0 and not return.",
    })],
  },
  {
    id: "lua-openresty",
    language: "Lua",
    framework: "OpenResty",
    summary: "nginx in the foreground. A daemonized master leaves Pinghub watching the wrong process.",
    build: "Write nginx.conf so it listens on the upstream port and does not set daemon on.",
    services: [proc({
      name: "web", kind: "backend", script: "openresty", args: ["-g", "daemon off;"], cwd: "",
      env: {}, instances: 1, execMode: "fork", maxMemory: "256M", killTimeoutMs: 15000, schedule: "",
      summary: "The same flag works with nginx if that is the binary you install.",
    })],
  },
  {
    id: "erlang",
    language: "Erlang",
    framework: "Erlang/OTP",
    summary: "A release in foreground mode.",
    build: "rebar3 as prod release.",
    services: [proc({
      name: "web", kind: "backend", script: "bin/app", args: ["foreground"], cwd: "_build/prod/rel/app",
      env: {}, instances: 1, execMode: "fork", maxMemory: "512M", killTimeoutMs: 30000, schedule: "",
      summary: "Replace app with the release name. foreground does not detach.",
    })],
  },
  {
    id: "c",
    language: "C",
    framework: "C",
    summary: "A release executable that stays attached to the supervisor.",
    build: "cmake --build build --config Release.",
    services: [proc({
      name: "web", kind: "backend", script: "app", args: [], cwd: "build",
      env: { PORT: "8080" },
      instances: 1, execMode: "fork", maxMemory: "256M", killTimeoutMs: 10000, schedule: "",
      summary: "On Windows use app.exe. Do not call daemon() or fork away from Pinghub.",
    })],
  },
  {
    id: "cpp",
    language: "C++",
    framework: "C++",
    summary: "A release executable. Drogon, Crow, and oat++ all end at a binary.",
    build: "cmake --build build --config Release.",
    services: [proc({
      name: "web", kind: "backend", script: "app", args: [], cwd: "build",
      env: { PORT: "8080" },
      instances: 1, execMode: "fork", maxMemory: "256M", killTimeoutMs: 15000, schedule: "",
      summary: "Bind 0.0.0.0 and stop on SIGINT. On Windows the file is app.exe.",
    })],
  },
  {
    id: "zig",
    language: "Zig",
    framework: "Zig",
    summary: "A ReleaseFast executable.",
    build: "zig build -Doptimize=ReleaseFast",
    services: [proc({
      name: "web", kind: "backend", script: "app", args: [], cwd: "zig-out/bin",
      env: { PORT: "8080" },
      instances: 1, execMode: "fork", maxMemory: "128M", killTimeoutMs: 10000, schedule: "",
      summary: "Rename app to the binary in zig-out/bin. On Windows add .exe.",
    })],
  },
  {
    id: "nim",
    language: "Nim",
    framework: "Nim",
    summary: "A release binary for Jester, Prologue, or httpbeast.",
    build: "nim c -d:release -d:danger -o:app src/server.nim",
    services: [proc({
      name: "web", kind: "backend", script: "app", args: [], cwd: "",
      env: { PORT: "8080" },
      instances: 1, execMode: "fork", maxMemory: "128M", killTimeoutMs: 10000, schedule: "",
      summary: "Bind 0.0.0.0. On Windows the file is app.exe.",
    })],
  },
];

export function languages() {
  return [...new Set(TEMPLATES.map((item) => item.language))];
}
