//! Aggregate per-boot measurements without pooling observations from different boots.
use super::{Board, Report, Settings, TIMINGS, VALUES, message_rate, percentiles};
use std::{collections::BTreeMap, fs, path::Path};

const CONFIG: [&str; 8] = [
    "online",
    "timer",
    "inbox_limit",
    "pool_capacity",
    "tail_depth",
    "resident_workers",
    "worker_yields",
    "burst_messages",
];

pub(super) fn identity(board: Board, profile: &str, placement: &str, report: &Report) -> String {
    let mut id = format!(
        "JAM-v1 {} {profile} {} {} {placement}",
        board.name(),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    for name in CONFIG {
        id.push_str(&format!(" {name}={}", report.values[name]));
    }
    id
}

#[derive(Clone, Copy, Debug)]
struct Distribution {
    median: f64,
    variance: Option<f64>,
    deviation: Option<f64>,
    cv: Option<f64>,
}

fn distribution(values: impl Iterator<Item = f64>) -> Distribution {
    let mut v: Vec<_> = values.collect();
    v.sort_by(f64::total_cmp);
    let n = v.len();
    let median = (v[(n - 1) / 2] + v[n / 2]) / 2.;
    let mean = v.iter().sum::<f64>() / n as f64;
    let variance =
        (n > 1).then(|| v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1) as f64);
    let deviation = variance.map(f64::sqrt);
    let cv = deviation.filter(|_| mean > 0.).map(|sd| 100. * sd / mean);
    Distribution {
        median,
        variance,
        deviation,
        cv,
    }
}

fn display(value: Option<f64>) -> String {
    value
        .map(|x| format!("{x:.1}"))
        .unwrap_or_else(|| "—".into())
}

type Metrics = BTreeMap<String, f64>;

fn read_reference(contents: &str, id: &str, current: &Metrics) -> Result<Metrics, String> {
    let mut lines = contents.lines();
    if lines.next() != Some(id) {
        return Err("configuration differs from saved baseline".into());
    }
    let mut reference = Metrics::new();
    for line in lines {
        let (key, raw) = line.split_once(' ').ok_or("malformed baseline")?;
        let value = raw
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v > 0.)
            .ok_or("invalid baseline value")?;
        if !current.contains_key(key) || reference.insert(key.to_string(), value).is_some() {
            return Err(format!("unexpected baseline metric {key}"));
        }
    }
    if reference.len() != current.len() {
        return Err("incomplete baseline".into());
    }
    Ok(reference)
}

fn compare(reference: &Metrics, metrics: &Metrics, threshold: f64) -> usize {
    println!("\nBaseline comparison  /  change in measured value  /  threshold {threshold}%");
    let mut count = 0;
    for (name, &value) in metrics {
        let old = reference[name];
        let change = (value - old) * 100. / old;
        let loss = if name.ends_with(".rate") {
            -change
        } else {
            change
        };
        let label = if loss > threshold {
            count += 1;
            "REGRESSION"
        } else if loss < -threshold {
            "improved"
        } else {
            ""
        };
        println!("{name:28} {old:12.1} → {value:12.1} {change:+8.1}%  {label}");
    }
    count
}

fn baseline(path: &Path, id: &str, metrics: &Metrics, settings: &Settings) -> Result<(), String> {
    if settings.save {
        if metrics.values().any(|&x| x <= 0.) {
            return Err("cannot save a zero performance metric".into());
        }
        let mut text = format!("{id}\n");
        for (key, value) in metrics {
            text.push_str(&format!("{key} {value}\n"));
        }
        let tmp = path.with_extension(format!("baseline.{}.tmp", std::process::id()));
        fs::write(&tmp, text)
            .and_then(|()| fs::rename(&tmp, path))
            .map_err(|e| e.to_string())?;
        println!("Saved baseline {}", path.display());
        return Ok(());
    }
    let text = match fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && settings.fail_above.is_none() => {
            println!("No baseline yet. Use --save-baseline to record this configuration.");
            return Ok(());
        }
        Err(e) => return Err(e.to_string()),
        Ok(text) => text,
    };
    let reference = match read_reference(&text, id, metrics) {
        Ok(values) => values,
        Err(error) if settings.fail_above.is_none() => {
            eprintln!("Comparison skipped — {error}");
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let count = compare(&reference, metrics, settings.fail_above.unwrap_or(10.));
    if count > 0 && settings.fail_above.is_some() {
        return Err(format!("{count} baseline regressions"));
    }
    Ok(())
}

pub(super) fn publish(
    reports: &[Report],
    stem: &Path,
    id: &str,
    settings: &Settings,
) -> Result<(), String> {
    let mut metrics = Metrics::new();
    let mut csv = settings.csv.then(|| String::from("metric,unit,value,p50,p95,p99,max,messages_per_second,trial_sd,trial_cv_percent,trial_variance,trials\n"));
    let n = reports.len();
    println!("\nTrial medians in ns / worst max / between-trial SD and CV of p50");
    println!(
        "{:20} {:>10} {:>10} {:>10} {:>10} {:>11} {:>10} {:>8}",
        "operation", "p50", "p95", "p99", "max", "messages/s", "SD", "CV %"
    );
    for name in TIMINGS {
        let rows: Vec<_> = reports
            .iter()
            .map(|r| percentiles(&r.samples[name]))
            .collect();
        let [p50, p95, p99] = [0, 1, 2].map(|i| distribution(rows.iter().map(|row| row[i] as f64)));
        let max = rows.iter().map(|row| row[3]).max().unwrap();
        let rate = if name.ends_with("_rtt") {
            let rate = distribution(
                reports
                    .iter()
                    .map(|r| message_rate(&r.samples[name]) as f64),
            )
            .median;
            metrics.insert(format!("{name}.rate"), rate);
            rate.to_string()
        } else {
            String::new()
        };
        metrics.insert(format!("{name}.p50"), p50.median);
        metrics.insert(format!("{name}.p95"), p95.median);
        println!(
            "{name:20} {:10.1} {:10.1} {:10.1} {max:10} {rate:>11} {:>10} {:>8}",
            p50.median,
            p95.median,
            p99.median,
            display(p50.deviation),
            display(p50.cv)
        );
        if let Some(csv) = &mut csv {
            csv.push_str(&format!(
                "{name},ns,,{},{},{},{max},{rate},{},{},{},{n}\n",
                p50.median,
                p95.median,
                p99.median,
                field(p50.deviation),
                field(p50.cv),
                field(p50.variance)
            ));
        }
    }
    println!(
        "\n{:<22} {:>14} {:12} {:>14} {:>8}",
        "metric", "median", "unit", "SD", "CV %"
    );
    for (name, unit) in VALUES {
        let d = distribution(reports.iter().map(|r| r.values[name] as f64));
        if unit == "messages/s" {
            metrics.insert(format!("{name}.rate"), d.median);
        }
        if name == "resident_per_actor" {
            metrics.insert(name.to_string(), d.median);
        }
        println!(
            "{name:22} {:14} {unit:12} {:>14} {:>8}",
            d.median,
            display(d.deviation),
            display(d.cv)
        );
        if let Some(csv) = &mut csv {
            csv.push_str(&format!(
                "{name},{unit},{},,,,,,{},{},{},{n}\n",
                d.median,
                field(d.deviation),
                field(d.cv),
                field(d.variance)
            ));
        }
    }
    let control = distribution(
        reports
            .iter()
            .map(|r| percentiles(&r.samples["calibration"])[0] as f64),
    );
    if control.cv.is_some_and(|cv| cv > 10.) {
        println!(
            "Warning — scheduler calibration CV exceeds 10%. Check host load before attributing changes to messaging."
        );
    }
    println!("Zero resource drift across {n} trial(s)");
    if let Some(csv) = csv {
        let path = stem.with_extension("csv");
        let raw_path = stem.with_file_name(format!(
            "{}-samples.csv",
            stem.file_name().unwrap().to_string_lossy()
        ));
        let mut raw = String::from("metric,sample,ns,trial\n");
        for (i, r) in reports.iter().enumerate() {
            for name in TIMINGS {
                for (index, time) in r.samples[name].iter().enumerate() {
                    raw.push_str(&format!("{name},{index},{time},{}\n", i + 1));
                }
            }
        }
        fs::write(&raw_path, raw)
            .and_then(|()| fs::write(&path, csv))
            .map_err(|e| e.to_string())?;
        println!("{}\n{}", path.display(), raw_path.display());
    }
    baseline(&stem.with_extension("baseline"), id, &metrics, settings)
}

fn field(value: Option<f64>) -> String {
    value.map(|x| x.to_string()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statistics_use_trial_medians_and_sample_variance() {
        let d = distribution([3., 1., 2.].into_iter());
        assert_eq!(d.median, 2.);
        assert_eq!(d.variance, Some(1.));
        assert_eq!(d.cv, Some(50.));
        assert_eq!(distribution([2., 5.].into_iter()).median, 3.5);
        assert_eq!(distribution([2.].into_iter()).deviation, None);
        assert_eq!(distribution([0., 0.].into_iter()).cv, None);
    }

    #[test]
    fn compare_rejects_incompatible_partial_duplicate_or_zero_data() {
        let current = Metrics::from([("spawn.p50".into(), 10.)]);
        for bad in [
            "other\nspawn.p50 1",
            "ok\n",
            "ok\nspawn.p50 1\nspawn.p50 1",
            "ok\nspawn.p50 0",
            "ok\nspawn.p50 NaN",
        ] {
            assert!(read_reference(bad, "ok", &current).is_err());
        }
    }

    #[test]
    fn lower_latency_and_higher_rates_are_better() {
        let data = |time, rate| {
            Metrics::from([
                ("spawn.p50".into(), time),
                ("many_to_one.rate".into(), rate),
            ])
        };
        let reference = data(100., 100.);
        assert_eq!(compare(&reference, &data(100., 90.), 10.), 0);
        assert_eq!(compare(&reference, &data(80., 115.), 10.), 0);
        assert_eq!(compare(&reference, &data(111., 85.), 10.), 2);
    }

    #[test]
    fn optional_exports_and_baseline_are_independent() {
        let dir = std::env::temp_dir().join(format!("jam-xtask-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let stem = dir.join("benchmark-release");
        let mut report = Report::default();
        for name in TIMINGS {
            report.samples.insert(name.into(), vec![10; 100]);
        }
        for (name, _) in VALUES {
            report.values.insert(name.into(), 123);
        }
        let mut runs = [report];
        let mut settings = Settings {
            trials: 1,
            ..Settings::default()
        };
        publish(&runs, &stem, "machine", &settings).unwrap();
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        settings.save = true;
        publish(&runs, &stem, "machine", &settings).unwrap();
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        settings.save = false;
        settings.csv = true;
        settings.fail_above = Some(10.);
        publish(&runs, &stem, "machine", &settings).unwrap();
        assert!(publish(&runs, &stem, "different", &settings).is_err());
        let csv = fs::read_to_string(stem.with_extension("csv")).unwrap();
        assert!(csv.lines().all(|line| line.split(',').count() == 12));
        assert_eq!(
            fs::read_to_string(dir.join("benchmark-release-samples.csv"))
                .unwrap()
                .lines()
                .count(),
            901
        );
        settings.csv = false;
        runs[0].values.insert("many_to_many".into(), 50);
        assert!(publish(&runs, &stem, "machine", &settings).is_err());
        assert_eq!(fs::read_to_string(stem.with_extension("csv")).unwrap(), csv);
        fs::remove_dir_all(dir).unwrap();
    }
}
