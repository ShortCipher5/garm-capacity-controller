import {useEffect, useMemo, useRef, useState} from "react";
import {runnerDiskHealthRows} from "./runner-disk-health.js";

const minute = 60_000;

// Never extend a server observation. An older controller can only describe
// health at snapshot time. Local aging is for display, never admission.
export function overviewProjection(data, now, interrupted) {
  const snapshot = Date.parse(data.observed_at);
  let next = now + minute;
  const hosts = data.hosts.map(host => {
    const observed = Date.parse(host.observed_at);
    const expires = typeof host.observation_valid_until === "string" &&
      /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(host.observation_valid_until)
      ? Date.parse(host.observation_valid_until) : NaN;
    const knownDeadline = Object.hasOwn(host, "observation_valid_until");
    const fresh = !interrupted && host.observation_fresh && observed > 0 && observed <= snapshot &&
      (knownDeadline ? expires > now && expires >= snapshot : now < snapshot + minute);
    if (fresh) next = Math.min(next, knownDeadline ? expires : snapshot + minute);
    const disk = interrupted ? [] : runnerDiskHealthRows(host.runner_disk_health, now);
    for (const row of disk) if (row.state === "current") next = Math.min(next, row.expires);
    return {...host, observation_fresh:fresh, diskRows:disk};
  });
  return {hosts, next, age:Math.max(0, Math.floor((now - snapshot) / minute))};
}

function pausedReason() {
  if (typeof document === "undefined") return "";
  if (!navigator.onLine) return "Offline";
  return document.visibilityState === "visible" ? "" : "Tab hidden";
}

export function useOverviewMonitor(data, busy, poll, period=minute) {
  const [enabled, setEnabled] = useState(false);
  const [paused, setPaused] = useState(pausedReason);
  const [invalidated, setInvalidated] = useState(null);
  const [tick, setTick] = useState(0);
  const active = useRef(null);
  const anchor = useMemo(() => ({base:Math.max(Date.parse(data.observed_at), Date.now()), start:performance.now()}), [data]);
  const now = Math.max(Date.now(), anchor.base + Math.floor(performance.now() - anchor.start), tick);
  const interrupted = !!paused || invalidated === data;
  const projection = overviewProjection(data, now, interrupted);

  useEffect(() => {
    function check() {
      const reason = pausedReason();
      setPaused(reason);
      if (reason) {
        active.current?.abort();
        setInvalidated(data);
      }
    }
    check();
    window.addEventListener("online", check);
    window.addEventListener("offline", check);
    document.addEventListener("visibilitychange", check);
    return () => {
      window.removeEventListener("online", check);
      window.removeEventListener("offline", check);
      document.removeEventListener("visibilitychange", check);
    };
  }, [data]);

  useEffect(() => {
    if (paused) return;
    const timer = setTimeout(() => setTick(projection.next), projection.next - now);
    return () => clearTimeout(timer);
  }, [paused, projection.next, now]);

  useEffect(() => {
    if (!enabled || paused || busy || !poll) return;
    const timer = setTimeout(async () => {
      if (pausedReason()) return;
      const controller = new AbortController();
      active.current = controller;
      try { await poll(controller.signal); }
      finally { if (active.current === controller) active.current = null; }
    }, interrupted ? 0 : period);
    return () => clearTimeout(timer);
  }, [enabled, paused, busy, data, interrupted, poll, period]);
  useEffect(() => () => active.current?.abort(), []);
  function toggle(value) {
    if (!value) active.current?.abort();
    setEnabled(value);
  }
  return {...projection, enabled, paused, interrupted, toggle};
}
