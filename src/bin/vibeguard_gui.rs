#![windows_subsystem = "windows"]

use slint::{ModelRc, SharedString, Timer, VecModel};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use vibeguard::config::VibeguardConfig;
use vibeguard::output::{format_html, format_json, format_sarif};
use vibeguard::rules::{all_rules, Finding, Severity};
use vibeguard::scanner::scan_directory;

slint::include_modules!();

#[derive(Default)]
struct AppState {
    all_findings: Vec<Finding>,
    filtered_findings: Vec<Finding>,
    files_scanned: usize,
    duration_ms: u128,
    current_folder: Option<PathBuf>,
    recent_folders: Vec<String>,
}

fn main() {
    if let Err(err) = run_gui() {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("VibeGuard Error")
            .set_description(format!("Failed to start VibeGuard: {err:#}"))
            .show();
    }
}

fn run_gui() -> Result<(), slint::PlatformError> {
    let app = AppWindow::new()?;
    app.set_app_version(env!("CARGO_PKG_VERSION").into());

    let recent = load_recent_folders();
    let state = Arc::new(Mutex::new(AppState {
        recent_folders: recent.clone(),
        ..Default::default()
    }));
    set_recent_model(&app, &recent);

    // Choose folder dialog
    {
        let weak = app.as_weak();
        let state = state.clone();
        app.on_choose_folder(move || {
            if let Some(folder) = rfd::FileDialog::new()
                .set_title("Choose Project Folder to Scan")
                .pick_folder()
            {
                if let Some(ui) = weak.upgrade() {
                    let path_str = folder.to_string_lossy().into_owned();
                    ui.set_selected_folder(path_str.clone().into());
                    trigger_scan(&ui, &state, path_str);
                }
            }
        });
    }

    // Start scan callback
    {
        let weak = app.as_weak();
        let state = state.clone();
        app.on_start_scan(move |folder| {
            if let Some(ui) = weak.upgrade() {
                trigger_scan(&ui, &state, folder.to_string());
            }
        });
    }

    // Recent folder clicked
    {
        let weak = app.as_weak();
        let state = state.clone();
        app.on_select_recent(move |folder| {
            if let Some(ui) = weak.upgrade() {
                let path_str = folder.to_string();
                ui.set_selected_folder(path_str.clone().into());
                trigger_scan(&ui, &state, path_str);
            }
        });
    }

    // Filter findings
    {
        let weak = app.as_weak();
        let state = state.clone();
        app.on_apply_filters(move |sev_idx, rule_id, query| {
            if let Some(ui) = weak.upgrade() {
                apply_filters_to_ui(&ui, &state, sev_idx, &rule_id, &query);
            }
        });
    }

    // Select finding
    {
        let weak = app.as_weak();
        let state = state.clone();
        app.on_select_finding(move |idx| {
            if let Some(ui) = weak.upgrade() {
                select_finding_in_ui(&ui, &state, idx);
            }
        });
    }

    // Copy fix
    {
        let weak = app.as_weak();
        app.on_copy_fix(move |text| {
            if let Some(ui) = weak.upgrade() {
                if copy_to_clipboard(&text) {
                    ui.set_copied_fix(true);
                    let w2 = ui.as_weak();
                    Timer::single_shot(Duration::from_secs(2), move || {
                        if let Some(u) = w2.upgrade() {
                            u.set_copied_fix(false);
                        }
                    });
                } else {
                    ui.set_error_message("Could not access system clipboard.".into());
                }
            }
        });
    }

    // Copy AI prompt
    {
        let weak = app.as_weak();
        app.on_copy_prompt(move |text| {
            if let Some(ui) = weak.upgrade() {
                if copy_to_clipboard(&text) {
                    ui.set_copied_prompt(true);
                    let w2 = ui.as_weak();
                    Timer::single_shot(Duration::from_secs(2), move || {
                        if let Some(u) = w2.upgrade() {
                            u.set_copied_prompt(false);
                        }
                    });
                } else {
                    ui.set_error_message("Could not access system clipboard.".into());
                }
            }
        });
    }

    // Open file location
    {
        let weak = app.as_weak();
        let state = state.clone();
        app.on_open_file_location(move |rel_file, _line| {
            let base = state.lock().unwrap().current_folder.clone();
            if let Some(root) = base {
                let target = root.join(rel_file.as_str());
                if let Err(err) = reveal_in_file_manager(&target) {
                    if let Some(ui) = weak.upgrade() {
                        ui.set_error_message(format!("Could not open file location: {err}").into());
                    }
                }
            }
        });
    }

    // Export report
    {
        let weak = app.as_weak();
        let state = state.clone();
        app.on_export_report(move |fmt| {
            if let Some(ui) = weak.upgrade() {
                export_report_dialog(&ui, &state, fmt.as_str());
            }
        });
    }

    // Save .vibeguard.toml settings
    {
        let weak = app.as_weak();
        let state = state.clone();
        app.on_save_settings(move || {
            if let Some(ui) = weak.upgrade() {
                save_settings_from_ui(&ui, &state);
            }
        });
    }

    // Open URL
    {
        let weak = app.as_weak();
        app.on_open_url(move |url| {
            if let Err(err) = open::that(url.as_str()) {
                if let Some(ui) = weak.upgrade() {
                    ui.set_error_message(format!("Could not open link: {err}").into());
                }
            }
        });
    }

    // Dismiss error
    {
        let weak = app.as_weak();
        app.on_dismiss_error(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_error_message("".into());
            }
        });
    }

    // Startup argument: `vibeguard-gui <folder>`
    if let Some(arg_path) = std::env::args().nth(1) {
        let trimmed = arg_path.trim().to_string();
        if !trimmed.is_empty() {
            app.set_selected_folder(trimmed.clone().into());
            trigger_scan(&app, &state, trimmed);
        }
    }

    app.run()
}

fn trigger_scan(ui: &AppWindow, state: &Arc<Mutex<AppState>>, folder: String) {
    let trimmed = folder.trim().to_string();
    if trimmed.is_empty() {
        ui.set_error_message("Please choose a project folder first.".into());
        return;
    }

    let path = PathBuf::from(&trimmed);
    if !path.exists() {
        ui.set_error_message(
            format!(
                "Folder not found: \"{}\". Please check the path and try again.",
                trimmed
            )
            .into(),
        );
        return;
    }

    ui.set_error_message("".into());
    ui.set_cfg_saved_banner(false);
    ui.set_scanning_status(format!("Scanning {}...", trimmed).into());
    ui.set_current_screen(1);

    let weak = ui.as_weak();
    let state_clone = state.clone();

    std::thread::spawn(move || {
        let scan_res = scan_directory(&path);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            match scan_res {
                Ok(result) => {
                    let canonical = path.canonicalize().unwrap_or(path);
                    let canonical_str = canonical.to_string_lossy().into_owned();

                    {
                        let mut st = state_clone.lock().unwrap();
                        st.all_findings = result.findings.clone();
                        st.files_scanned = result.files_scanned;
                        st.duration_ms = result.duration_ms;
                        st.current_folder = Some(canonical);
                        push_recent_folder(&mut st.recent_folders, &canonical_str);
                        save_recent_folders(&st.recent_folders);
                        set_recent_model(&ui, &st.recent_folders);
                    }

                    ui.set_selected_folder(canonical_str.into());
                    ui.set_files_scanned(result.files_scanned as i32);
                    ui.set_scan_duration_ms(result.duration_ms as i32);

                    let crit = result
                        .findings
                        .iter()
                        .filter(|f| f.severity == Severity::Critical)
                        .count() as i32;
                    let high = result
                        .findings
                        .iter()
                        .filter(|f| f.severity == Severity::High)
                        .count() as i32;
                    let med = result
                        .findings
                        .iter()
                        .filter(|f| f.severity == Severity::Medium)
                        .count() as i32;

                    ui.set_critical_count(crit);
                    ui.set_high_count(high);
                    ui.set_medium_count(med);
                    ui.set_total_count(result.findings.len() as i32);

                    load_config_into_ui(&ui, &result.config);

                    ui.set_filter_severity(0);
                    ui.set_filter_rule("All".into());
                    ui.set_search_query("".into());
                    apply_filters_to_ui(&ui, &state_clone, 0, "All", "");
                    ui.set_current_screen(2);
                }
                Err(err) => {
                    ui.set_current_screen(0);
                    ui.set_error_message(format!("Could not scan folder: {err:#}").into());
                }
            }
        });
    });
}

fn apply_filters_to_ui(
    ui: &AppWindow,
    state: &Arc<Mutex<AppState>>,
    sev_idx: i32,
    rule_id: &str,
    query: &str,
) {
    let q_lower = query.trim().to_ascii_lowercase();
    let filtered: Vec<Finding> = {
        let st = state.lock().unwrap();
        st.all_findings
            .iter()
            .filter(|f| {
                let sev_ok = match sev_idx {
                    1 => f.severity == Severity::Critical,
                    2 => f.severity >= Severity::High,
                    3 => f.severity >= Severity::Medium,
                    _ => true,
                };
                let rule_ok = rule_id == "All" || f.rule_id.eq_ignore_ascii_case(rule_id);
                let query_ok = q_lower.is_empty()
                    || f.title.to_ascii_lowercase().contains(&q_lower)
                    || f.file.to_ascii_lowercase().contains(&q_lower)
                    || f.rule_id.to_ascii_lowercase().contains(&q_lower)
                    || f.plain_english.to_ascii_lowercase().contains(&q_lower);
                sev_ok && rule_ok && query_ok
            })
            .cloned()
            .collect()
    };

    let items: Vec<FindingItem> = filtered
        .iter()
        .enumerate()
        .map(|(i, f)| to_finding_item(i as i32, f))
        .collect();

    let is_empty = {
        let mut st = state.lock().unwrap();
        st.filtered_findings = filtered;
        st.filtered_findings.is_empty()
    };
    ui.set_findings(ModelRc::new(VecModel::from(items)));

    if is_empty {
        ui.set_selected_finding_idx(-1);
    } else {
        select_finding_in_ui(ui, state, 0);
    }
}

fn select_finding_in_ui(ui: &AppWindow, state: &Arc<Mutex<AppState>>, idx: i32) {
    let st = state.lock().unwrap();
    if idx >= 0 && (idx as usize) < st.filtered_findings.len() {
        let f = &st.filtered_findings[idx as usize];
        ui.set_selected_finding_idx(idx);
        ui.set_selected_finding(to_finding_item(idx, f));
        ui.set_copied_fix(false);
        ui.set_copied_prompt(false);
    } else {
        ui.set_selected_finding_idx(-1);
    }
}

fn to_finding_item(index: i32, f: &Finding) -> FindingItem {
    FindingItem {
        index,
        rule_id: f.rule_id.clone().into(),
        title: f.title.clone().into(),
        severity: f.severity.to_string().into(),
        confidence: f.confidence.to_string().into(),
        file: f.file.clone().into(),
        line: f.line as i32,
        snippet: f.snippet.clone().into(),
        plain_english: f.plain_english.clone().into(),
        fix_snippet: f.fix_snippet.clone().into(),
        ai_prompt: f.ai_prompt.clone().into(),
    }
}

fn load_config_into_ui(ui: &AppWindow, cfg: &VibeguardConfig) {
    let sev_idx = match cfg.min_severity {
        Some(Severity::High) => 1,
        Some(Severity::Critical) => 2,
        _ => 0,
    };
    ui.set_cfg_min_severity(sev_idx);
    ui.set_cfg_exclude(cfg.exclude.join(", ").into());
    ui.set_cfg_disable_vg001(cfg.is_rule_disabled("VG001"));
    ui.set_cfg_disable_vg002(cfg.is_rule_disabled("VG002"));
    ui.set_cfg_disable_vg003(cfg.is_rule_disabled("VG003"));
    ui.set_cfg_disable_vg004(cfg.is_rule_disabled("VG004"));
    ui.set_cfg_disable_vg005(cfg.is_rule_disabled("VG005"));
    ui.set_cfg_disable_vg006(cfg.is_rule_disabled("VG006"));
    ui.set_cfg_disable_vg007(cfg.is_rule_disabled("VG007"));
    ui.set_cfg_disable_vg008(cfg.is_rule_disabled("VG008"));
}

fn save_settings_from_ui(ui: &AppWindow, state: &Arc<Mutex<AppState>>) {
    let Some(root) = state.lock().unwrap().current_folder.clone() else {
        ui.set_error_message("Choose a project folder first before saving settings.".into());
        return;
    };

    let min_severity = match ui.get_cfg_min_severity() {
        1 => Some(Severity::High),
        2 => Some(Severity::Critical),
        _ => Some(Severity::Medium),
    };

    let cfg_exclude = ui.get_cfg_exclude();
    let exclude: Vec<String> = cfg_exclude
        .split([',', '\n'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let mut disable_rules = Vec::new();
    let checks = [
        ("VG001", ui.get_cfg_disable_vg001()),
        ("VG002", ui.get_cfg_disable_vg002()),
        ("VG003", ui.get_cfg_disable_vg003()),
        ("VG004", ui.get_cfg_disable_vg004()),
        ("VG005", ui.get_cfg_disable_vg005()),
        ("VG006", ui.get_cfg_disable_vg006()),
        ("VG007", ui.get_cfg_disable_vg007()),
        ("VG008", ui.get_cfg_disable_vg008()),
    ];
    for (id, disabled) in checks {
        if disabled {
            disable_rules.push(id.to_string());
        }
    }

    let cfg = VibeguardConfig {
        exclude,
        disable_rules,
        min_severity,
    };

    match cfg.save(&root) {
        Ok(()) => {
            ui.set_error_message("".into());
            ui.set_cfg_saved_banner(true);
        }
        Err(err) => {
            ui.set_error_message(format!("Failed to save .vibeguard.toml: {err:#}").into());
        }
    }
}

fn export_report_dialog(ui: &AppWindow, state: &Arc<Mutex<AppState>>, fmt: &str) {
    let (default_name, ext) = match fmt {
        "sarif" => ("vibeguard-report.sarif", "sarif"),
        "html" => ("vibeguard-report.html", "html"),
        _ => ("vibeguard-report.json", "json"),
    };

    let Some(dest) = rfd::FileDialog::new()
        .set_title("Export VibeGuard Report")
        .set_file_name(default_name)
        .add_filter(fmt.to_uppercase(), &[ext])
        .save_file()
    else {
        return;
    };

    let st = state.lock().unwrap();
    let project_str = st
        .current_folder
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".".to_string());

    let content_res = match fmt {
        "sarif" => format_sarif(&st.all_findings, &all_rules()),
        "html" => Ok(format_html(
            &st.all_findings,
            &project_str,
            st.files_scanned,
            st.duration_ms,
        )),
        _ => format_json(&st.all_findings, st.files_scanned, st.duration_ms),
    };

    match content_res.and_then(|body| fs::write(&dest, body).map_err(anyhow::Error::from)) {
        Ok(()) => ui.set_error_message("".into()),
        Err(err) => ui.set_error_message(format!("Failed to export report: {err:#}").into()),
    }
}

fn copy_to_clipboard(text: &str) -> bool {
    arboard::Clipboard::new()
        .and_then(|mut cb| cb.set_text(text.to_string()))
        .is_ok()
}

fn reveal_in_file_manager(target: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        if target.exists() {
            std::process::Command::new("explorer")
                .arg(format!("/select,{}", target.display()))
                .spawn()
                .map_err(|e| e.to_string())?;
            return Ok(());
        }
    }
    let dir = target.parent().unwrap_or(target);
    open::that(dir).map_err(|e| e.to_string())
}

fn recent_file_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(not(target_os = "windows"))]
    let base = std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"));

    base.map(|b| b.join("VibeGuard").join("recent.json"))
}

fn load_recent_folders() -> Vec<String> {
    let Some(path) = recent_file_path() else {
        return Vec::new();
    };
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default()
}

fn save_recent_folders(folders: &[String]) {
    let Some(path) = recent_file_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(folders) {
        let _ = fs::write(path, json);
    }
}

fn push_recent_folder(list: &mut Vec<String>, folder: &str) {
    list.retain(|item| item != folder);
    list.insert(0, folder.to_string());
    list.truncate(8);
}

fn set_recent_model(ui: &AppWindow, folders: &[String]) {
    let items: Vec<SharedString> = folders.iter().map(|s| s.clone().into()).collect();
    ui.set_recent_folders(ModelRc::new(VecModel::from(items)));
}
