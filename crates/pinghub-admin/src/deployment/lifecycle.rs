use super::*;

#[derive(Deserialize)]
pub(super) struct Change {
    generation: u64,
    #[serde(default)]
    confirm: String,
}

pub(super) async fn action(
    State(state): State<Arc<Admin>>,
    IdPath((name, action)): IdPath<(String, String)>,
    Json(change): Json<Change>,
) -> Response {
    let _gate = state.deployment.lock().await;
    let root = root(&state);
    let Ok(mut record) = read_record(&root, &name) else {
        return problem(StatusCode::NOT_FOUND, "Unknown deployment.");
    };
    let Some(current) = record.current.clone() else {
        return problem(StatusCode::CONFLICT, "No active release.");
    };
    let external = !current.spec.existing.is_empty();
    if record.generation != change.generation
        || record.pending.is_some()
        || record.active()
        || record.operation.as_ref().is_some_and(|a| a != &action)
    {
        return problem(
            StatusCode::CONFLICT,
            "Refresh the release or retry the interrupted action.",
        );
    }
    let valid = match action.as_str() {
        "disconnect" => external,
        "stop" | "restart" => !external && !record.stopped,
        "start" => !external && record.stopped && !record.retired,
        "remove" => !external && !record.retired,
        "restore" => record.retired,
        "purge" => record.retired && change.confirm == name,
        _ => false,
    };
    if !valid {
        return problem(StatusCode::CONFLICT, "Invalid action for this release.");
    }
    if let Err(e) = can_start(&root, &current.spec) {
        return problem(StatusCode::CONFLICT, e);
    }
    if record.operation.is_none() && !record.stopped && !current.spec.hostname.is_empty() {
        record.saved_route = state
            .snapshot
            .load()
            .config
            .http
            .routers
            .get(&format!("deployment-{name}"))
            .cloned();
    }
    record.operation = Some(action.clone());
    record.last_request = None;
    if let Err(e) = record.event(&root, "changing", format!("Requested {action}")) {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    let response = (StatusCode::ACCEPTED, Json(record.view(false))).into_response();
    let admin = state.clone();
    tokio::spawn(async move {
        let result = perform(&admin, &root, &name, &mut record, &current, &action).await;
        let _gate = admin.deployment.lock().await;
        match result {
            Ok((phase, message)) => {
                record.operation = None;
                let _ = record.event(&root, phase, message);
            }
            Err(e) => {
                let _ = record.event(&root, "recoveryRequired", e);
            }
        }
    });
    response
}

async fn perform(
    state: &Arc<Admin>,
    root: &Path,
    name: &str,
    record: &mut Record,
    current: &Revision,
    action: &str,
) -> Result<(&'static str, &'static str), String> {
    let spec = &current.spec;
    let template = recipe(&spec.recipe)?;
    if matches!(action, "stop" | "restart" | "remove" | "disconnect") {
        if !spec.hostname.is_empty()
            && !record.stopped
            && !detach(state, &format!("deployment-{name}"))
                .await
                .status()
                .is_success()
        {
            return Err("Route changed. Resolve ownership before retrying.".into());
        }
        if !record.stopped {
            stop_revision(root, name, current).await?;
        }
    }
    match action {
        "start" | "restart" | "restore" => {
            ensure_credentials(&root.join(name), template, spec)?;
            activate_with_route(state, root, name, current, record.saved_route.as_ref()).await?;
            record.saved_route = None;
            record.stopped = false;
            record.retired = false;
            Ok((
                "healthy",
                "Started the saved release and verified readiness",
            ))
        }
        "stop" => {
            record.stopped = true;
            Ok(("stopped", "Stopped runtime and detached traffic"))
        }
        _ => {
            let persistent = template.private || !spec.storage_path.is_empty();
            if action == "purge" {
                // Only this project's Compose file and named volumes. Never act on
                // arbitrary volume names supplied by a browser or pipeline.
                let mut cmd = engine_command(spec.engine, root, name, None);
                cmd.args(["down", "--volumes"]);
                run(cmd, 90, "Could not remove project data.").await?;
            }
            record.publisher.clear();
            record.previous = None;
            if persistent && action == "remove" {
                record.stopped = true;
                record.retired = true;
                return Ok((
                    "removed",
                    "Runtime removed. Named volume and credentials retained.",
                ));
            }
            record.current = None;
            record.saved_route = None;
            record.retired = false;
            record.stopped = false;
            if action == "disconnect" {
                Ok((
                    "disconnected",
                    "Disconnected. The external service was left running.",
                ))
            } else {
                let _ = std::fs::remove_file(root.join(name).join("credentials.env"));
                Ok((
                    "removed",
                    if action == "purge" {
                        "Removed project volumes and credentials"
                    } else {
                        "Removed runtime"
                    },
                ))
            }
        }
    }
}

pub(super) async fn wait_worker(
    engine: Engine,
    name: &str,
    slot: Option<&str>,
) -> Result<(), String> {
    let id = deployment_container(engine, name, slot).await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut cmd = Command::new(engine.program());
    cmd.args([
        "inspect",
        "--format",
        "{{.State.Running}} {{.RestartCount}}",
        &id,
    ]);
    if run(cmd, 6, "Worker inspection failed.").await?.trim() != "true 0" {
        return Err("Worker exited or restarted during startup.".into());
    }
    Ok(())
}

/// One explicitly requested sample. No engine calls on the inventory timer.
pub(super) async fn check(
    State(state): State<Arc<Admin>>,
    IdPath(name): IdPath<String>,
) -> Response {
    let Ok(record) = read_record(&root(&state), &name) else {
        return problem(StatusCode::NOT_FOUND, "Unknown deployment.");
    };
    let Some(current) = record.current else {
        return problem(StatusCode::CONFLICT, "No active release.");
    };
    if record.stopped {
        return Json(json!({"status":"Stopped"})).into_response();
    }
    let result = observe(&state, &name, &current).await;
    match result {
        Ok(status) => Json(json!({"status":status})).into_response(),
        Err(e) => problem(StatusCode::SERVICE_UNAVAILABLE, e),
    }
}

async fn observe(state: &Admin, name: &str, current: &Revision) -> Result<&'static str, String> {
    let s = &current.spec;
    let r = recipe(&s.recipe)?;
    let endpoint = if !s.existing.is_empty() {
        if r.private {
            tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::TcpStream::connect(&s.existing),
            )
            .await
            .map_err(|_| "Connection timed out.")?
            .map_err(|_| "Connection failed.")?;
            return Ok("TCP reachable");
        }
        s.existing.clone()
    } else {
        if execution_engine() != Some(s.engine) {
            return Err("Engine unavailable.".into());
        }
        let id = deployment_container(s.engine, name, current.slot.as_deref()).await?;
        if r.private || s.hostname.is_empty() {
            let mut cmd = Command::new(s.engine.program());
            cmd.args(["inspect", "--format", "{{json .State}}", &id]);
            let doc: Value = serde_json::from_str(&run(cmd, 6, "Inspection failed.").await?)
                .map_err(|_| "Invalid inspection.")?;
            return match doc["Health"]["Status"].as_str() {
                Some("healthy") => Ok("Container healthy"),
                Some(_) => Err("Container has not passed health checks.".into()),
                None if doc["Running"] == true => Ok("Running · no health check"),
                _ => Err("Container stopped.".into()),
            };
        }
        state
            .snapshot
            .load()
            .config
            .managed_routes
            .get(&format!("deployment-{name}"))
            .ok_or("Route missing.")?
            .upstream
            .clone()
    };
    let mut cmd = Command::new("curl");
    cmd.args([
        "-q",
        "--noproxy",
        "*",
        "-fsS",
        "--max-time",
        "3",
        "--output",
        if cfg!(windows) { "NUL" } else { "/dev/null" },
        "--",
        &format!("{}{}", endpoint.trim_end_matches('/'), s.readiness),
    ]);
    run(cmd, 4, "Readiness failed.").await?;
    Ok("HTTP ready")
}
