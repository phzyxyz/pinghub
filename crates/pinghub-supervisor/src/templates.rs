//! Turn a framework id and an app directory into process specs that can start.
//!
//! The directory is read first. A missing build, a dev-only start script, or a
//! server that cannot run on this operating system is an error, and nothing is saved.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::model::{Desired, ExecMode, Instances, Kind, ServiceSpec};

#[derive(Debug)]
pub struct Prepared {
    pub summary: String,
    pub services: Vec<(String, ServiceSpec)>,
}

pub fn prepare(id: &str, directory: &Path) -> Result<Prepared, String> {
    if !directory.is_dir() {
        return Err(format!("{} is not a directory", directory.display()));
    }
    // Registration only reads the artifact. Starting even a short-lived
    // worker or scheduler can consume production jobs.
    // Preserve the exact command and port defaults shown during review.
    // A stopped process may be edited before the operator starts it.
    prepare_with(id, directory, &SystemProbe)
}

fn prepare_with(id: &str, directory: &Path, probe: &dyn Probe) -> Result<Prepared, String> {
    if !directory.is_dir() {
        return Err(format!("{} is not a directory", directory.display()));
    }
    let (summary, services) = match id {
        "node-http" | "express" | "fastify" => ("Node production server", vec![named("web", node_start(directory)?)]),
        "nest" => ("NestJS", vec![named("web", node_file(directory, &["dist/main.js"], "npm run build")?)]),
        "next" => ("Next.js", vec![named("web", next_server(directory)?)]),
        "nuxt" => ("Nuxt", vec![named("web", node_file(directory, &[".output/server/index.mjs"], "npm run build")?)]),
        "remix" => ("Remix", vec![named("web", remix_server(directory)?)]),
        "sveltekit" => ("SvelteKit", vec![named("web", sveltekit(directory)?)]),
        "astro" => ("Astro", vec![named("web", node_file(directory, &["dist/server/entry.mjs"], "build with the Node adapter in standalone mode")?)]),
        "deno" => ("Deno", vec![named("web", deno_server(directory, probe)?)]),
        "bun" => ("Bun", vec![named("web", bun_server(directory, probe)?)]),
        "django" => django(directory, probe)?,
        "fastapi" => ("FastAPI", vec![named("web", fastapi(directory, probe)?)]),
        "flask" => ("Flask", vec![named("web", flask(directory, probe)?)]),
        "rails" => rails(directory, probe)?,
        "sinatra" => ("Sinatra", vec![named("web", sinatra(directory, probe)?)]),
        "go" => ("Go", vec![named("web", native_bin(directory, &["app", "server"], "go build -o app .")?)]),
        "rust" => ("Rust", vec![named("web", rust_bin(directory)?)]),
        "spring" | "micronaut" | "clojure" => ("JVM service", vec![named("web", jar_server(directory)?)]),
        "quarkus" => ("Quarkus", vec![named("web", quarkus(directory)?)]),
        "dotnet" => ("ASP.NET Core", vec![named("web", dotnet_server(directory, probe)?)]),
        "laravel" => laravel(directory, probe)?,
        "symfony" => symfony(directory, probe)?,
        "php-fpm" => ("PHP-FPM", vec![named("web", php_fpm(directory, probe)?)]),
        "phoenix" => ("Phoenix", vec![named("web", phoenix(directory)?)]),
        "play" => ("Play", vec![named("web", play(directory)?)]),
        "vapor" => ("Vapor", vec![named("web", native_bin(directory, &["App", "app"], "swift build -c release")?)]),
        "dart" => ("Dart", vec![named("web", native_bin(directory, &["bin/server"], "dart compile exe bin/server.dart -o bin/server")?)]),
        "crystal" | "nim" => ("Native server", vec![named("web", native_bin(directory, &["app"], "build the release binary named app")?)]),
        "haskell" => ("Haskell", vec![named("web", native_bin(directory, &["server"], "copy the built executable to ./server")?)]),
        "ocaml" => ("OCaml", vec![named("web", ocaml_bin(directory)?)]),
        "perl" => ("Mojolicious", vec![named("web", perl_app(directory, probe)?)]),
        "r-plumber" => ("Plumber", vec![named("web", tool_script(directory, probe, "Rscript", &["plumber.R"], &["-e", "plumber::plumb('plumber.R')$run(host='0.0.0.0', port=8000)"])?)]),
        "julia" => ("Julia", vec![named("web", tool_script(directory, probe, "julia", &["server.jl"], &["--project=.", "--optimize=2", "server.jl"])?)]),
        "lua-openresty" => ("OpenResty", vec![named("web", openresty(directory, probe)?)]),
        "erlang" => ("Erlang", vec![named("web", erlang(directory)?)]),
        "c" | "cpp" => ("Native server", vec![named("web", native_bin(directory, &["build/app", "build/Release/app", "app"], "cmake --build build --config Release")?)]),
        "zig" => ("Zig", vec![named("web", zig_bin(directory)?)]),
        other => return Err(format!("unknown template `{other}`")),
    };
    Ok(Prepared { summary: summary.into(), services })
}

fn named(name: &str, spec: ServiceSpec) -> (String, ServiceSpec) {
    (name.into(), spec)
}

trait Probe {
    fn tool(&self, name: &str) -> bool;
}

struct SystemProbe;

impl Probe for SystemProbe {
    fn tool(&self, name: &str) -> bool {
        on_path(name)
    }

}

fn on_path(name: &str) -> bool {
    let Ok(path) = std::env::var("PATH") else { return false };
    for dir in std::env::split_paths(&path) {
        if dir.join(name).is_file() {
            return true;
        }
        for ext in ["exe", "cmd", "bat"] {
            if dir.join(format!("{name}.{ext}")).is_file() {
                return true;
            }
        }
    }
    false
}

fn require_tool(probe: &dyn Probe, name: &str) -> Result<(), String> {
    if probe.tool(name) { Ok(()) } else { Err(format!("{name} is not installed")) }
}

fn python_bin(probe: &dyn Probe) -> Result<String, String> {
    if probe.tool("python3") { Ok("python3".into()) } else if probe.tool("python") { Ok("python".into()) } else { Err("python3 is not installed".into()) }
}

fn node_start(dir: &Path) -> Result<ServiceSpec, String> {
    let start = start_script(dir)?;
    if dev_script(&start) {
        return Err(format!("package.json start is `{start}`, a dev server. Use the production command, then add the template again."));
    }
    require_file(dir, "package.json")?;
    Ok(spec(Kind::Backend, "npm", vec!["run".into(), "start".into()], dir, env(&[("NODE_ENV", "production"), ("HOST", "0.0.0.0"), ("PORT", "3000")]), "512M", 10_000, ""))
}

fn node_file(dir: &Path, files: &[&str], build: &str) -> Result<ServiceSpec, String> {
    let file = first_file(dir, files).ok_or_else(|| format!("missing {}. {build} first.", files.join(" or ")))?;
    Ok(spec(Kind::Backend, "node", vec![rel(dir, &file)], dir, env(&[("NODE_ENV", "production"), ("HOST", "0.0.0.0"), ("PORT", "3000")]), "768M", 15_000, ""))
}

fn next_server(dir: &Path) -> Result<ServiceSpec, String> {
    if let Some(file) = first_file(dir, &[".next/standalone/server.js"]) {
        return Ok(spec(Kind::Frontend, "node", vec![rel(dir, &file)], dir, env(&[("NODE_ENV", "production"), ("HOSTNAME", "0.0.0.0"), ("PORT", "3000")]), "1G", 15_000, ""));
    }
    if !dir.join(".next").is_dir() {
        return Err("Next.js has no .next build. Run npm run build first.".into());
    }
    let start = start_script(dir)?;
    if !start.contains("next start") {
        return Err(format!("package.json start is `{start}`. It must run next start."));
    }
    Ok(spec(Kind::Frontend, "npm", vec!["run".into(), "start".into(), "--".into(), "-H".into(), "0.0.0.0".into(), "-p".into(), "3000".into()], dir, env(&[("NODE_ENV", "production")]), "1G", 15_000, ""))
}

fn remix_server(dir: &Path) -> Result<ServiceSpec, String> {
    if first_file(dir, &["build/server/index.js", "build/index.js"]).is_none() {
        return Err("Remix has no build/server/index.js. Run the production build first.".into());
    }
    let start = start_script(dir)?;
    if dev_script(&start) {
        return Err(format!("package.json start is `{start}`, a dev server."));
    }
    Ok(spec(Kind::Frontend, "npm", vec!["run".into(), "start".into()], dir, env(&[("NODE_ENV", "production"), ("HOST", "0.0.0.0"), ("PORT", "3000")]), "768M", 15_000, ""))
}

fn sveltekit(dir: &Path) -> Result<ServiceSpec, String> {
    require_file(dir, "build/index.js")?;
    let mut values = env(&[("HOST", "0.0.0.0"), ("PORT", "3000"), ("NODE_ENV", "production")]);
    if let Some(origin) = dotenv(dir, "ORIGIN") {
        values.insert("ORIGIN".into(), origin);
    }
    Ok(spec(Kind::Frontend, "node", vec!["build/index.js".into()], dir, values, "512M", 10_000, ""))
}

fn deno_server(dir: &Path, probe: &dyn Probe) -> Result<ServiceSpec, String> {
    require_tool(probe, "deno")?;
    let file = first_file(dir, &["main.ts", "server.ts", "src/main.ts", "src/server.ts"]).ok_or("no main.ts or server.ts")?;
    Ok(spec(Kind::Backend, "deno", vec!["run".into(), "--allow-net".into(), "--allow-env".into(), "--allow-read".into(), rel(dir, &file)], dir, env(&[("PORT", "8000")]), "512M", 10_000, ""))
}

fn bun_server(dir: &Path, probe: &dyn Probe) -> Result<ServiceSpec, String> {
    require_tool(probe, "bun")?;
    let file = first_file(dir, &["dist/index.js", "src/index.ts"]).ok_or("no dist/index.js or src/index.ts")?;
    Ok(spec(Kind::Backend, "bun", vec![rel(dir, &file)], dir, env(&[("NODE_ENV", "production"), ("HOST", "0.0.0.0"), ("PORT", "3000")]), "512M", 10_000, ""))
}

fn django(dir: &Path, probe: &dyn Probe) -> Result<(&'static str, Vec<(String, ServiceSpec)>), String> {
    let python = python_bin(probe)?;
    let wsgi = find_named(dir, "wsgi.py").ok_or("no wsgi.py. Apply this from the Django project root.")?;
    let module = module_name(dir, &wsgi);
    let settings = quoted_after(&fs::read_to_string(&wsgi).unwrap_or_default(), "DJANGO_SETTINGS_MODULE").unwrap_or_else(|| module.replace(".wsgi", ".settings"));
    let (program, args) = wsgi_command(probe, &python, &format!("{module}:application"), "8000")?;
    let services = vec![named("web", spec(Kind::Backend, &program, args, dir, env(&[("DJANGO_SETTINGS_MODULE", &settings), ("PYTHONUNBUFFERED", "1")]), "1G", 25_000, ""))];
    Ok(("Django", services))
}

fn fastapi(dir: &Path, probe: &dyn Probe) -> Result<ServiceSpec, String> {
    let python = python_bin(probe)?;
    let file = find_call(dir, "FastAPI(").ok_or("no FastAPI() app. Expected main.py or app/main.py.")?;
    let module = module_name(dir, &file);
    let var = assigned_call(&fs::read_to_string(&file).unwrap_or_default(), "FastAPI(").unwrap_or_else(|| "app".into());
    let target = format!("{module}:{var}");
    let (program, args) = asgi_command(probe, &python, &target, "8000")?;
    Ok(spec(Kind::Backend, &program, args, dir, env(&[("PYTHONUNBUFFERED", "1")]), "1G", 20_000, ""))
}

fn flask(dir: &Path, probe: &dyn Probe) -> Result<ServiceSpec, String> {
    let python = python_bin(probe)?;
    let file = find_call(dir, "Flask(").ok_or("no Flask() app. Expected app.py.")?;
    let module = module_name(dir, &file);
    let var = assigned_call(&fs::read_to_string(&file).unwrap_or_default(), "Flask(").unwrap_or_else(|| "app".into());
    let (program, args) = wsgi_command(probe, &python, &format!("{module}:{var}"), "8000")?;
    Ok(spec(Kind::Backend, &program, args, dir, env(&[("PYTHONUNBUFFERED", "1")]), "768M", 25_000, ""))
}

fn wsgi_command(_probe: &dyn Probe, python: &str, app: &str, port: &str) -> Result<(String, Vec<String>), String> {
    if cfg!(windows) {
            Ok((python.into(), vec!["-m".into(), "waitress".into(), format!("--listen=0.0.0.0:{port}"), app.into()]))
    } else {
            Ok((python.into(), vec!["-m".into(), "gunicorn".into(), app.into(), "--bind".into(), format!("0.0.0.0:{port}"), "--workers".into(), workers().into(), "--timeout".into(), "30".into(), "--graceful-timeout".into(), "20".into(), "--access-logfile".into(), "-".into(), "--error-logfile".into(), "-".into()]))
    }
}

fn asgi_command(_probe: &dyn Probe, python: &str, app: &str, port: &str) -> Result<(String, Vec<String>), String> {
    let mut args = vec!["-m".into(), "uvicorn".into(), app.into(), "--host".into(), "0.0.0.0".into(), "--port".into(), port.into(), "--proxy-headers".into(), "--forwarded-allow-ips".into(), "127.0.0.1".into()];
    if !cfg!(windows) {
        args.push("--workers".into());
        args.push(workers().into());
    }
    Ok((python.into(), args))
}

fn rails(dir: &Path, probe: &dyn Probe) -> Result<(&'static str, Vec<(String, ServiceSpec)>), String> {
    require_file(dir, "Gemfile")?;
    require_file(dir, "config/application.rb")?;
    require_tool(probe, "bundle")?;
    if !lock_has(dir, "puma") && !gemfile_has(dir, "puma") {
        return Err("Gemfile has no puma".into());
    }
    let mut values = env(&[("RAILS_ENV", "production"), ("RAILS_LOG_TO_STDOUT", "true"), ("RAILS_SERVE_STATIC_FILES", "true")]);
    if !cfg!(windows) {
        values.insert("WEB_CONCURRENCY".into(), workers().into());
    }
    let mut services = vec![named("web", spec(Kind::Backend, "bundle", vec!["exec".into(), "puma".into(), "-e".into(), "production".into(), "-b".into(), "tcp://0.0.0.0:3000".into()], dir, values, "1G", 30_000, ""))];
    if lock_has(dir, "sidekiq") || gemfile_has(dir, "sidekiq") {
        services.push(named("worker", spec(Kind::Worker, "bundle", vec!["exec".into(), "sidekiq".into(), "-e".into(), "production".into()], dir, env(&[("RAILS_ENV", "production"), ("RAILS_LOG_TO_STDOUT", "true")]), "1G", 30_000, "")));
    }
    Ok(("Rails", services))
}

fn sinatra(dir: &Path, probe: &dyn Probe) -> Result<ServiceSpec, String> {
    require_file(dir, "config.ru")?;
    require_file(dir, "Gemfile")?;
    require_tool(probe, "bundle")?;
    Ok(spec(Kind::Backend, "bundle", vec!["exec".into(), "puma".into(), "-e".into(), "production".into(), "-b".into(), "tcp://0.0.0.0:3000".into(), "config.ru".into()], dir, env(&[("RACK_ENV", "production")]), "512M", 20_000, ""))
}

fn rust_bin(dir: &Path) -> Result<ServiceSpec, String> {
    let name = cargo_package(dir)?;
    native_bin(dir, &[&format!("target/release/{name}")], "cargo build --release")
}

fn spring_like_ok(file: &Path) -> bool {
    let name = file.file_name().and_then(|v| v.to_str()).unwrap_or("");
    name.ends_with(".jar") && !name.contains("sources") && !name.contains("javadoc") && !name.starts_with("original-")
}

fn jar_server(dir: &Path) -> Result<ServiceSpec, String> {
    let mut jars = Vec::new();
    for root in [dir.join("target"), dir.join("build/libs"), dir.to_path_buf()] {
        if let Ok(read) = fs::read_dir(&root) {
            for entry in read.flatten() {
                let path = entry.path();
                if path.is_file() && spring_like_ok(&path) {
                    jars.push(path);
                }
            }
        }
    }
    if jars.is_empty() {
        return Err("no runnable jar. Package the app first.".into());
    }
    jars.sort_by_key(|path| fs::metadata(path).map(|meta| meta.len()).unwrap_or(0));
    let jar = jars.pop().unwrap();
    Ok(spec(Kind::Backend, "java", vec!["-Xms128m".into(), "-Xmx512m".into(), "-jar".into(), rel(dir, &jar)], dir, env(&[("SERVER_ADDRESS", "0.0.0.0"), ("SERVER_PORT", "8080")]), "1G", 30_000, ""))
}

fn quarkus(dir: &Path) -> Result<ServiceSpec, String> {
    let jar = dir.join("target/quarkus-app/quarkus-run.jar");
    if !jar.is_file() {
        return Err("target/quarkus-app/quarkus-run.jar is missing. Package the app first.".into());
    }
    Ok(spec(Kind::Backend, "java", vec!["-Xms128m".into(), "-Xmx512m".into(), "-jar".into(), "quarkus-run.jar".into()], &dir.join("target/quarkus-app"), env(&[("QUARKUS_HTTP_HOST", "0.0.0.0"), ("QUARKUS_HTTP_PORT", "8080"), ("QUARKUS_PROFILE", "prod")]), "1G", 20_000, ""))
}

fn dotnet_server(dir: &Path, probe: &dyn Probe) -> Result<ServiceSpec, String> {
    require_tool(probe, "dotnet")?;
    let mut found = Vec::new();
    walk(dir, 5, &mut found);
    let deps: Vec<_> = found.into_iter().filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json") && path.file_name().and_then(|name| name.to_str()).unwrap_or("").ends_with(".deps.json") && !path.components().any(|part| part.as_os_str() == "obj")).collect();
    let deps = prefer_publish(deps);
    let deps = one(deps, "published .NET app")?;
    let stem = deps.file_name().and_then(|name| name.to_str()).unwrap_or("").trim_end_matches(".deps.json");
    let dll = deps.with_file_name(format!("{stem}.dll"));
    if !dll.is_file() {
        return Err(format!("{} is missing beside its deps.json", dll.display()));
    }
    let cwd = dll.parent().unwrap_or(dir);
    Ok(spec(Kind::Backend, "dotnet", vec![dll.file_name().unwrap().to_string_lossy().into_owned()], cwd, env(&[("ASPNETCORE_ENVIRONMENT", "Production"), ("ASPNETCORE_URLS", "http://0.0.0.0:8080")]), "1G", 30_000, ""))
}

fn laravel(dir: &Path, probe: &dyn Probe) -> Result<(&'static str, Vec<(String, ServiceSpec)>), String> {
    require_file(dir, "artisan")?;
    require_tool(probe, "php")?;
    if !composer_has(dir, "laravel/octane") {
        return Err("composer.json has no laravel/octane".into());
    }
    require_tool(probe, "frankenphp")?;
    let values = env(&[("APP_ENV", "production"), ("APP_DEBUG", "false")]);
    Ok(("Laravel", vec![
        named("web", spec(Kind::Backend, "php", vec!["artisan".into(), "octane:start".into(), "--server=frankenphp".into(), "--host=0.0.0.0".into(), "--port=8000".into()], dir, values.clone(), "512M", 20_000, "")),
        named("worker", spec(Kind::Worker, "php", vec!["artisan".into(), "queue:work".into(), "--sleep=1".into(), "--tries=3".into(), "--max-time=3600".into()], dir, values.clone(), "512M", 30_000, "")),
        named("schedule", spec(Kind::Cron, "php", vec!["artisan".into(), "schedule:run".into()], dir, values, "256M", 60_000, "* * * * *")),
    ]))
}

fn symfony(dir: &Path, probe: &dyn Probe) -> Result<(&'static str, Vec<(String, ServiceSpec)>), String> {
    require_file(dir, "bin/console")?;
    require_tool(probe, "php")?;
    if !composer_has(dir, "symfony/messenger") {
        return Err("composer.json has no symfony/messenger".into());
    }
    let fpm = php_fpm_bin(probe)?;
    Ok(("Symfony", vec![
        named("web", spec(Kind::Backend, &fpm, vec!["-F".into()], dir, env(&[("APP_ENV", "prod")]), "512M", 20_000, "")),
        named("worker", spec(Kind::Worker, "php", vec!["bin/console".into(), "messenger:consume".into(), "async".into(), "--time-limit=3600".into(), "--memory-limit=256M".into(), "--env=prod".into()], dir, env(&[("APP_ENV", "prod")]), "512M", 30_000, "")),
    ]))
}

fn php_fpm(dir: &Path, probe: &dyn Probe) -> Result<ServiceSpec, String> {
    let _ = dir;
    if cfg!(windows) {
        return Err("PHP-FPM does not ship with Windows PHP. Use this template on Linux.".into());
    }
    let fpm = php_fpm_bin(probe)?;
    Ok(spec(Kind::Backend, &fpm, vec!["-F".into()], dir, BTreeMap::new(), "512M", 20_000, ""))
}

fn php_fpm_bin(probe: &dyn Probe) -> Result<String, String> {
    for name in ["php-fpm", "php-fpm8.4", "php-fpm8.3", "php-fpm8.2", "php-fpm8.1"] {
        if probe.tool(name) {
            return Ok(name.into());
        }
    }
    Err("php-fpm is not installed".into())
}

fn phoenix(dir: &Path) -> Result<ServiceSpec, String> {
    let mut bins = Vec::new();
    walk(dir, 6, &mut bins);
    let servers: Vec<_> = bins.into_iter().filter(|path| path.file_name().and_then(|name| name.to_str()) == Some("server") && path.parent().and_then(|parent| parent.file_name()).and_then(|name| name.to_str()) == Some("bin")).collect();
    let server = one(servers, "mix release bin/server")?;
    let cwd = server.parent().and_then(|path| path.parent()).unwrap_or(dir);
    // The runtime environment owns Phoenix secrets. Do not copy them to
    // the process catalog, which is readable through the admin console.
    let values = env(&[("PHX_SERVER", "true"), ("PORT", "4000")]);
    Ok(spec(Kind::Backend, "bin/server", vec![], cwd, values, "1G", 30_000, ""))
}

fn play(dir: &Path) -> Result<ServiceSpec, String> {
    let mut files = Vec::new();
    walk(dir, 6, &mut files);
    let bins: Vec<_> = files.into_iter().filter(|path| {
        let name = path.file_name().and_then(|value| value.to_str()).unwrap_or("");
        name == "app" || name == "app.bat"
    }).collect();
    let bin = one(bins, "Play bin/app")?;
    let cwd = bin.parent().and_then(|path| path.parent()).unwrap_or(dir);
    let script = rel(cwd, &bin);
    Ok(spec(Kind::Backend, &script, vec!["-Dhttp.port=9000".into(), "-Dplay.server.http.address=0.0.0.0".into()], cwd, BTreeMap::new(), "1G", 30_000, ""))
}

fn perl_app(dir: &Path, probe: &dyn Probe) -> Result<ServiceSpec, String> {
    require_tool(probe, "perl")?;
    let mut files = Vec::new();
    if let Ok(read) = fs::read_dir(dir.join("script")) {
        for entry in read.flatten() {
            if entry.path().is_file() {
                files.push(entry.path());
            }
        }
    }
    let script = one(files, "script/ in the Mojolicious app")?;
    Ok(spec(Kind::Backend, "perl", vec![rel(dir, &script), "prefork".into(), "-m".into(), "production".into(), "-l".into(), "http://*:3000".into(), "-w".into(), workers().into()], dir, BTreeMap::new(), "512M", 20_000, ""))
}

fn tool_script(dir: &Path, probe: &dyn Probe, tool: &str, needed: &[&str], args: &[&str]) -> Result<ServiceSpec, String> {
    require_tool(probe, tool)?;
    for file in needed {
        require_file(dir, file)?;
    }
    Ok(spec(Kind::Backend, tool, args.iter().map(|arg| (*arg).to_string()).collect(), dir, env(&[("PORT", "8000")]), "1G", 20_000, ""))
}

fn openresty(dir: &Path, probe: &dyn Probe) -> Result<ServiceSpec, String> {
    require_file(dir, "nginx.conf")?;
    let bin = if probe.tool("openresty") { "openresty" } else if probe.tool("nginx") { "nginx" } else { return Err("openresty or nginx is not installed".into()) };
    Ok(spec(Kind::Backend, bin, vec!["-p".into(), dir.to_string_lossy().into_owned(), "-c".into(), "nginx.conf".into(), "-g".into(), "daemon off;".into()], dir, BTreeMap::new(), "256M", 15_000, ""))
}

fn erlang(dir: &Path) -> Result<ServiceSpec, String> {
    let mut files = Vec::new();
    walk(dir, 6, &mut files);
    let bins: Vec<_> = files.into_iter().filter(|path| {
        let name = path.file_name().and_then(|value| value.to_str()).unwrap_or("");
        path.parent().and_then(|parent| parent.file_name()).and_then(|value| value.to_str()) == Some("bin") && name != "nodetool" && name != "install_upgrade.escript" && !name.ends_with(".boot")
    }).collect();
    let bin = one(bins, "release bin script")?;
    let cwd = bin.parent().and_then(|path| path.parent()).unwrap_or(dir);
    Ok(spec(Kind::Backend, &rel(cwd, &bin), vec!["foreground".into()], cwd, BTreeMap::new(), "512M", 30_000, ""))
}

fn ocaml_bin(dir: &Path) -> Result<ServiceSpec, String> {
    let root = dir.join("_build/default/bin");
    let mut files = Vec::new();
    if let Ok(read) = fs::read_dir(&root) {
        for entry in read.flatten() {
            let path = entry.path();
            let name = path.file_name().and_then(|value| value.to_str()).unwrap_or("");
            if path.is_file() && !name.ends_with(".o") && !name.ends_with(".cmi") && !name.ends_with(".cmx") {
                files.push(path);
            }
        }
    }
    let bin = one(files, "dune executable in _build/default/bin")?;
    Ok(spec(Kind::Backend, &rel(dir, &bin), vec![], dir, env(&[("PORT", "8080")]), "256M", 10_000, ""))
}

fn zig_bin(dir: &Path) -> Result<ServiceSpec, String> {
    let root = dir.join("zig-out/bin");
    let mut files = Vec::new();
    if let Ok(read) = fs::read_dir(&root) {
        for entry in read.flatten() {
            let path = entry.path();
            let name = path.file_name().and_then(|value| value.to_str()).unwrap_or("");
            if path.is_file() && !name.ends_with(".pdb") && !name.ends_with(".lib") {
                files.push(path);
            }
        }
    }
    let bin = one(files, "zig-out/bin executable")?;
    Ok(spec(Kind::Backend, &rel(dir, &bin), vec![], dir, env(&[("PORT", "8080")]), "128M", 10_000, ""))
}

fn native_bin(dir: &Path, names: &[&str], build: &str) -> Result<ServiceSpec, String> {
    let mut candidates = Vec::new();
    for name in names {
        candidates.push((*name).to_string());
        if !name.ends_with(".exe") {
            candidates.push(format!("{name}.exe"));
        }
    }
    let refs: Vec<_> = candidates.iter().map(String::as_str).collect();
    let file = first_file(dir, &refs).ok_or_else(|| format!("release binary is missing. {build} first."))?;
    Ok(spec(Kind::Backend, &rel(dir, &file), vec![], dir, env(&[("PORT", "8080")]), "256M", 15_000, ""))
}

fn spec(kind: Kind, script: &str, args: Vec<String>, cwd: &Path, env: BTreeMap<String, String>, memory: &str, kill: u64, schedule: &str) -> ServiceSpec {
    let mut spec = ServiceSpec::default();
    spec.kind = kind;
    spec.script = script.into();
    spec.args = args;
    spec.cwd = cwd.to_string_lossy().into_owned();
    spec.env = env;
    spec.instances = Instances::Fixed(1);
    spec.exec_mode = ExecMode::Fork;
    spec.autorestart = kind != Kind::Cron;
    spec.min_uptime_ms = 5_000;
    spec.max_restarts = 16;
    spec.restart_delay_ms = 2_000;
    spec.exp_backoff = true;
    spec.max_memory = memory.into();
    spec.kill_timeout_ms = kill;
    spec.schedule = schedule.into();
    spec.autostart = true;
    spec.desired = Desired::Stopped;
    spec.merge_logs = true;
    spec.time_prefix = true;
    spec.listen_timeout_ms = 8_000;
    spec
}

fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(key, value)| ((*key).to_string(), (*value).to_string())).collect()
}

fn workers() -> &'static str {
    if cfg!(windows) { "1" } else { "2" }
}

fn start_script(dir: &Path) -> Result<String, String> {
    let text = fs::read_to_string(dir.join("package.json")).map_err(|_| "package.json is missing")?;
    let value: serde_json::Value = serde_json::from_str(&text).map_err(|_| "package.json is not valid JSON")?;
    value.get("scripts").and_then(|scripts| scripts.get("start")).and_then(|item| item.as_str()).map(str::to_string).ok_or_else(|| "package.json has no start script".into())
}

fn dev_script(script: &str) -> bool {
    let lower = script.to_ascii_lowercase();
    ["nodemon", "ts-node-dev", "ts-node", "vite", "next dev", "nuxt dev", "ng serve", "webpack-dev-server", "react-scripts start", "astro dev", "remix dev"].iter().any(|item| lower.contains(item))
}

fn require_file(dir: &Path, rel_path: &str) -> Result<(), String> {
    if dir.join(rel_path).is_file() { Ok(()) } else { Err(format!("{rel_path} is missing")) }
}

fn first_file(dir: &Path, names: &[&str]) -> Option<PathBuf> {
    names.iter().map(|name| dir.join(name)).find(|path| path.is_file())
}

fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/")
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth == 0 { return; }
    let Ok(read) = fs::read_dir(dir) else { return };
    for entry in read.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(name.as_str(), "node_modules" | ".git" | "venv" | ".venv" | "vendor" | "site-packages") {
                continue;
            }
            walk(&path, depth - 1, out);
        } else {
            out.push(path);
        }
    }
}

fn find_named(dir: &Path, file_name: &str) -> Option<PathBuf> {
    let mut files = Vec::new();
    walk(dir, 4, &mut files);
    files.into_iter().find(|path| path.file_name().and_then(|name| name.to_str()) == Some(file_name))
}

fn find_call(dir: &Path, call: &str) -> Option<PathBuf> {
    let mut files = Vec::new();
    walk(dir, 4, &mut files);
    files.into_iter().filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("py")).find(|path| {
        fs::read_to_string(path).map(|text| text.contains(call)).unwrap_or(false)
    })
}

fn module_name(root: &Path, file: &Path) -> String {
    let rel_path = file.strip_prefix(root).unwrap_or(file);
    let mut parts: Vec<String> = rel_path.components().map(|part| part.as_os_str().to_string_lossy().into_owned()).collect();
    if let Some(last) = parts.last_mut() {
        if let Some(stripped) = last.strip_suffix(".py") {
            *last = stripped.to_string();
        }
    }
    parts.join(".")
}

fn assigned_call(text: &str, call: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        let Some((name, rest)) = line.split_once('=') else { continue };
        if rest.trim_start().starts_with(call) {
            let name = name.trim();
            if !name.is_empty() && name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn quoted_after(text: &str, key: &str) -> Option<String> {
    let rest = text.get(text.find(key)? + key.len()..)?;
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        if ch == '\'' || ch == '"' {
            let mut out = String::new();
            for next in chars.by_ref() {
                if next == ch { break; }
                out.push(next);
            }
            if out.contains('.') {
                return Some(out);
            }
        }
    }
    None
}

fn dotenv(dir: &Path, key: &str) -> Option<String> {
    if let Ok(value) = std::env::var(key) {
        if !value.is_empty() { return Some(value); }
    }
    for file in [".env", ".env.production", ".env.prod"] {
        let Ok(text) = fs::read_to_string(dir.join(file)) else { continue };
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix(&format!("{key}=")) {
                let rest = rest.trim().trim_matches('"').trim_matches('\'');
                if !rest.is_empty() { return Some(rest.to_string()); }
            }
        }
    }
    None
}

fn cargo_package(dir: &Path) -> Result<String, String> {
    let text = fs::read_to_string(dir.join("Cargo.toml")).map_err(|_| "Cargo.toml is missing".to_string())?;
    let mut package = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            package = line == "[package]";
            continue;
        }
        if package {
            if let Some(rest) = line.strip_prefix("name") {
                let rest = rest.trim().trim_start_matches('=').trim().trim_matches('"');
                if !rest.is_empty() { return Ok(rest.to_string()); }
            }
        }
    }
    Err("Cargo.toml has no package name".into())
}

fn composer_has(dir: &Path, package: &str) -> bool {
    fs::read_to_string(dir.join("composer.json")).unwrap_or_default().contains(&format!("\"{package}\""))
}

fn gemfile_has(dir: &Path, gem: &str) -> bool {
    let text = fs::read_to_string(dir.join("Gemfile")).unwrap_or_default();
    text.contains(&format!("\"{gem}\"")) || text.contains(&format!("'{gem}'"))
}

fn lock_has(dir: &Path, gem: &str) -> bool {
    fs::read_to_string(dir.join("Gemfile.lock")).unwrap_or_default().lines().any(|line| line.trim() == gem || line.trim().starts_with(&format!("{gem} ")))
}

fn prefer_publish(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let published: Vec<_> = paths.iter().filter(|path| path.components().any(|part| matches!(part.as_os_str().to_str(), Some("out" | "publish")))).cloned().collect();
    if !published.is_empty() { paths = published; }
    paths
}

fn one(mut items: Vec<PathBuf>, what: &str) -> Result<PathBuf, String> {
    items.sort();
    match items.len() {
        0 => Err(format!("{what} was not found")),
        1 => Ok(items.remove(0)),
        _ => Err(format!("found more than one {what}")),
    }
}

#[cfg(test)]
struct Yes;

#[cfg(test)]
impl Probe for Yes {
    fn tool(&self, _: &str) -> bool { true }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("pinghub-tpl-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn an_empty_directory_is_refused() {
        let dir = scratch("empty");
        let Err(error) = prepare_with("express", &dir, &Yes) else { panic!("expected a missing package.json"); };
        assert!(error.contains("package.json"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_dev_start_script_is_refused() {
        let dir = scratch("dev");
        fs::write(dir.join("package.json"), r#"{"scripts":{"start":"nodemon server.js"}}"#).unwrap();
        let Err(error) = prepare_with("express", &dir, &Yes) else { panic!("expected a dev script rejection"); };
        assert!(error.contains("dev server"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn express_uses_the_production_start_script() {
        let dir = scratch("express");
        fs::write(dir.join("package.json"), r#"{"scripts":{"start":"node ./bin/www"}}"#).unwrap();
        let prepared = prepare_with("express", &dir, &Yes).unwrap();
        let (_, spec) = &prepared.services[0];
        assert_eq!(spec.script, "npm");
        assert_eq!(spec.args, vec!["run", "start"]);
        assert_eq!(spec.desired, Desired::Stopped);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn django_reads_the_real_wsgi_module() {
        let dir = scratch("django");
        fs::create_dir_all(dir.join("shop")).unwrap();
        fs::write(dir.join("shop/wsgi.py"), "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shop.settings')\n").unwrap();
        let prepared = prepare_with("django", &dir, &Yes).unwrap();
        let (_, web) = prepared.services.iter().find(|(name, _)| name == "web").unwrap();
        assert!(web.args.iter().any(|arg| arg == "shop.wsgi:application"), "{:?}", web.args);
        assert_eq!(web.env.get("DJANGO_SETTINGS_MODULE").map(String::as_str), Some("shop.settings"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nest_refuses_to_start_without_the_build() {
        let dir = scratch("nest");
        let Err(error) = prepare_with("nest", &dir, &Yes) else { panic!("expected a missing build"); };
        assert!(error.contains("dist/main.js"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_php_fpm_is_refused() {
        let dir = scratch("fpm");
        let result = prepare_with("php-fpm", &dir, &Yes);
        if cfg!(windows) {
            let Err(error) = result else { panic!("php-fpm should be refused on Windows"); };
            assert!(error.contains("Windows"), "{error}");
        } else {
            assert!(result.is_ok());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phoenix_does_not_copy_secrets_into_the_catalog() {
        let dir = scratch("phoenix");
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::write(dir.join("bin/server"), "").unwrap();
        fs::write(dir.join(".env"), "SECRET_KEY_BASE=secret\nDATABASE_URL=private").unwrap();
        let preview = prepare("phoenix", &dir).unwrap();
        let registered = prepare("phoenix", &dir).unwrap();
        assert_eq!(preview.services[0].1.env, registered.services[0].1.env);
        assert_eq!(registered.services[0].1.env.len(), 2);
        assert_eq!(registered.services[0].1.env["PORT"], "4000");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn registration_never_installs_or_runs_a_project() {
        let dir = scratch("registration");
        fs::write(dir.join("package.json"), r#"{"scripts":{"start":"node missing.js","install":"exit 1"}}"#).unwrap();
        let plan = prepare("node-http", &dir).unwrap();
        assert_eq!(plan.services.len(), 1);
        assert_eq!(plan.services[0].1.desired, Desired::Stopped);
        assert!(!dir.join("package-lock.json").exists());
        let _ = fs::remove_dir_all(dir);
    }
}
