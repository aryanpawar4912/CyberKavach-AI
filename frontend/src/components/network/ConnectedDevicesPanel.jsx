import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  GitBranch,
  Laptop,
  Radar,
  RefreshCw,
  Router,
  Search,
  Server,
  ShieldAlert,
  Table2,
  Wifi,
  X,
} from 'lucide-react';
import { EmptyState, ErrorState, LoadingState } from '../common/States';
import { networkService } from '../../services/otherServices';

const DISCOVERY_SOURCE_LABELS = {
  arp_response: 'ARP Response',
  neighbor_table: 'Neighbor Table',
  local_host: 'Local Host',
};

const STATUS_BADGE_MAP = {
  idle: { label: 'IDLE', cls: 'border-border bg-bg-card text-text-muted' },
  scanning: { label: 'SCANNING', cls: 'border-accent-emerald/40 bg-accent-emerald-dim/40 text-accent-emerald' },
  completed: { label: 'COMPLETED', cls: 'border-status-safe/40 bg-status-safe-dim/40 text-status-safe' },
  completed_with_warnings: { label: 'COMPLETED (WARNINGS)', cls: 'border-status-warning/40 bg-status-warning-dim/40 text-status-warning' },
};

export default function ConnectedDevicesPanel() {
  const [interfaces, setInterfaces] = useState([]);
  const [selectedInterface, setSelectedInterface] = useState('');
  const [npcapAvailable, setNpcapAvailable] = useState(true);
  const [statusData, setStatusData] = useState(null);
  const [loadingInterfaces, setLoadingInterfaces] = useState(true);
  const [discovering, setDiscovering] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [permissionDenied, setPermissionDenied] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [sourceFilter, setSourceFilter] = useState('all');
  const [viewMode, setViewMode] = useState('table');

  const loadInitial = useCallback(async (signal) => {
    setLoadingInterfaces(true);
    setError('');
    setPermissionDenied(false);
    try {
      const [ifaceRes, statusRes] = await Promise.all([
        networkService.deviceInterfaces({ signal }),
        networkService.deviceStatus({ signal }),
      ]);
      const ifaceList = ifaceRes?.interfaces || [];
      setInterfaces(ifaceList);
      setNpcapAvailable(Boolean(ifaceRes?.npcap_available));
      setStatusData(statusRes || null);

      const candidate =
        statusRes?.selected_interface ||
        ifaceRes?.default_interface ||
        (ifaceList[0]?.name || '');
      const preferred = ifaceList.some((i) => i.name === candidate)
        ? candidate
        : (ifaceList[0]?.name || '');
      setSelectedInterface(preferred);
    } catch (err) {
      if (err.code === 'ERR_CANCELED') return;
      if (err.response?.status === 403) {
        setPermissionDenied(true);
        setError('Your role does not have permission to view local network device discovery.');
      } else {
        setError(err.response?.data?.error || 'Could not load network interfaces or discovery status.');
      }
    } finally {
      if (!signal?.aborted) setLoadingInterfaces(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    loadInitial(controller.signal);
    return () => controller.abort();
  }, [loadInitial]);

  const handleDiscover = async () => {
    setDiscovering(true);
    setError('');
    setPermissionDenied(false);
    try {
      const payload = selectedInterface ? { interface: selectedInterface } : {};
      const result = await networkService.discoverDevices(payload, { timeout: 15000 });
      setStatusData(result);
    } catch (err) {
      if (err.code === 'ECONNABORTED') {
        setError('Discovery request timed out while waiting for local ARP responses.');
      } else if (err.response?.status === 403) {
        setPermissionDenied(true);
        setError('Only Investigators can initiate active local network discovery scans.');
      } else {
        setError(err.response?.data?.error || 'Local device discovery failed.');
      }
    } finally {
      setDiscovering(false);
    }
  };

  const handleRefresh = async () => {
    setRefreshing(true);
    setError('');
    try {
      const [ifaceRes, statusRes] = await Promise.all([
        networkService.deviceInterfaces(),
        networkService.deviceStatus(),
      ]);
      setInterfaces(ifaceRes?.interfaces || []);
      setNpcapAvailable(Boolean(ifaceRes?.npcap_available));
      setStatusData(statusRes || null);
    } catch (err) {
      setError(err.response?.data?.error || 'Could not refresh discovery status.');
    } finally {
      setRefreshing(false);
    }
  };

  const activeIfaceMeta = useMemo(
    () => interfaces.find((i) => i.name === selectedInterface) || null,
    [interfaces, selectedInterface],
  );

  const devices = statusData?.devices || [];
  const filteredDevices = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return devices.filter((dev) => {
      if (sourceFilter !== 'all' && dev.discovery_method !== sourceFilter) {
        return false;
      }
      if (!q) return true;
      return (
        (dev.ip_address || '').toLowerCase().includes(q) ||
        (dev.mac_address || '').toLowerCase().includes(q) ||
        (dev.hostname || '').toLowerCase().includes(q) ||
        (dev.manufacturer || '').toLowerCase().includes(q)
      );
    });
  }, [devices, searchQuery, sourceFilter]);

  const currentStatusKey = discovering ? 'scanning' : (statusData?.status || 'idle');
  const statusBadge = STATUS_BADGE_MAP[currentStatusKey] || STATUS_BADGE_MAP.idle;
  const warnings = statusData?.warnings || [];

  const displayLocalIp = statusData?.local_ipv4 || activeIfaceMeta?.local_ipv4 || 'Unavailable';
  const displaySubnet = statusData?.subnet || activeIfaceMeta?.subnet || 'Unavailable';
  const displayGateway = statusData?.default_gateway || activeIfaceMeta?.default_gateway || 'Unavailable';
  const displayLastScan = statusData?.last_scan_at
    ? new Date(statusData.last_scan_at).toLocaleString()
    : 'Not scanned yet';

  return (
    <div className="flex flex-1 flex-col overflow-hidden bg-bg-primary text-text-primary">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-bg-secondary/30 px-5 py-3">
        <div>
          <div className="flex items-center gap-2.5">
            <h2 className="text-base font-semibold tracking-tight text-text-primary">
              MY CONNECTED NETWORK DEVICES
            </h2>
            <span className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider ${statusBadge.cls}`}>
              {statusBadge.label}
            </span>
          </div>
          <p className="text-2xs text-text-muted">
            Discover devices responding on the local network visible to this CyberKavach host.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="text-xs text-text-muted">
            Interface
            <select
              aria-label="Network interface selector"
              value={selectedInterface}
              onChange={(e) => setSelectedInterface(e.target.value)}
              disabled={loadingInterfaces || discovering || interfaces.length === 0}
              className="ml-2 max-w-64 rounded border border-border bg-bg-card px-2.5 py-1.5 text-xs text-text-primary"
            >
              {interfaces.length === 0 ? (
                <option value="">No eligible private interface</option>
              ) : (
                interfaces.map((iface) => (
                  <option key={iface.name} value={iface.name}>
                    {iface.name} — {iface.local_ipv4} ({iface.subnet}){iface.is_default ? ' [Default]' : ''}
                  </option>
                ))
              )}
            </select>
          </label>

          <button
            type="button"
            onClick={handleDiscover}
            disabled={discovering || loadingInterfaces || !selectedInterface}
            className="ck-btn-primary flex items-center gap-1.5 rounded border border-accent-emerald/50 bg-accent-emerald-dim/60 px-3 py-1.5 text-xs font-medium text-accent-emerald hover:bg-accent-emerald-dim disabled:opacity-50"
          >
            <Radar size={13} className={discovering ? 'animate-spin' : ''} />
            {discovering ? 'Discovering…' : 'Discover Devices'}
          </button>

          <button
            type="button"
            onClick={handleRefresh}
            disabled={refreshing || discovering}
            className="ck-btn flex items-center gap-1.5 text-xs"
          >
            <RefreshCw size={12} className={refreshing ? 'animate-spin' : ''} />
            Refresh Devices
          </button>
        </div>
      </div>

      {/* Telemetry Summary Strip */}
      <div className="grid grid-cols-2 gap-2 border-b border-border bg-bg-secondary/60 px-5 py-2.5 text-xs md:grid-cols-6">
        <div className="rounded border border-border/70 bg-bg-card/60 px-3 py-1.5">
          <div className="text-[10px] uppercase tracking-wider text-text-muted">Discovered Devices</div>
          <div className="font-mono text-sm font-semibold text-accent-emerald">{statusData?.total_devices ?? 0}</div>
        </div>
        <div className="rounded border border-border/70 bg-bg-card/60 px-3 py-1.5">
          <div className="text-[10px] uppercase tracking-wider text-text-muted">Selected Interface</div>
          <div className="truncate font-mono text-xs text-text-primary">{statusData?.selected_interface || selectedInterface || 'None'}</div>
        </div>
        <div className="rounded border border-border/70 bg-bg-card/60 px-3 py-1.5">
          <div className="text-[10px] uppercase tracking-wider text-text-muted">Local IPv4</div>
          <div className="font-mono text-xs text-text-primary">{displayLocalIp}</div>
        </div>
        <div className="rounded border border-border/70 bg-bg-card/60 px-3 py-1.5">
          <div className="text-[10px] uppercase tracking-wider text-text-muted">Private Subnet</div>
          <div className="font-mono text-xs text-text-primary">{displaySubnet}</div>
        </div>
        <div className="rounded border border-border/70 bg-bg-card/60 px-3 py-1.5">
          <div className="text-[10px] uppercase tracking-wider text-text-muted">Default Gateway</div>
          <div className="font-mono text-xs text-text-primary">{displayGateway}</div>
        </div>
        <div className="rounded border border-border/70 bg-bg-card/60 px-3 py-1.5">
          <div className="text-[10px] uppercase tracking-wider text-text-muted">Last Scan</div>
          <div className="truncate font-mono text-[11px] text-text-primary">{displayLastScan}</div>
        </div>
      </div>

      {/* Filter & Search Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-bg-secondary/40 px-5 py-2">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-2 rounded border border-border bg-bg-card px-2.5 py-1 text-xs">
            <Search size={12} className="text-text-muted" />
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search by IP, MAC, or hostname"
              className="w-56 bg-transparent text-xs text-text-primary outline-none"
            />
            {searchQuery && (
              <button type="button" onClick={() => setSearchQuery('')} aria-label="Clear device search">
                <X size={12} />
              </button>
            )}
          </div>

          <label className="text-xs text-text-muted">
            Discovery Source
            <select
              aria-label="Filter by discovery source"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="ml-2 rounded border border-border bg-bg-card px-2 py-1 text-xs text-text-primary"
            >
              <option value="all">All sources</option>
              <option value="arp_response">ARP Response</option>
              <option value="neighbor_table">Neighbor Table</option>
              <option value="local_host">Local Host</option>
            </select>
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex rounded-lg border border-border bg-bg-card p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setViewMode('table')}
              className={`flex items-center gap-1 rounded px-2 py-1 ${viewMode === 'table' ? 'bg-accent-glow text-accent-cyan' : 'text-text-muted hover:text-text-primary'}`}
            >
              <Table2 size={12} /> Table
            </button>
            <button
              type="button"
              onClick={() => setViewMode('topology')}
              className={`flex items-center gap-1 rounded px-2 py-1 ${viewMode === 'topology' ? 'bg-accent-glow text-accent-cyan' : 'text-text-muted hover:text-text-primary'}`}
            >
              <GitBranch size={12} /> Topology
            </button>
          </div>
          <span className="text-2xs text-text-muted">
            Showing {filteredDevices.length} of {devices.length} observed device(s) · Passive/ARP RFC1918 only
          </span>
        </div>
      </div>

      {/* Warnings & Errors */}
      {!npcapAvailable && !loadingInterfaces && (
        <div className="mx-5 mt-3 flex items-center gap-2 rounded border border-status-warning/40 bg-status-warning-dim/30 px-3 py-2 text-xs text-status-warning">
          <AlertTriangle size={14} className="shrink-0" />
          <span>Npcap driver is unavailable or inactive; active ARP discovery may fall back to the OS neighbor table.</span>
        </div>
      )}

      {warnings.map((warn, idx) => (
        <div
          key={idx}
          className="mx-5 mt-2 flex items-center gap-2 rounded border border-status-warning/40 bg-status-warning-dim/30 px-3 py-2 text-xs text-status-warning"
        >
          <AlertTriangle size={14} className="shrink-0" />
          <span>{warn}</span>
        </div>
      ))}

      {permissionDenied && (
        <div className="mx-5 mt-3 flex items-center gap-2 rounded border border-status-critical/40 bg-status-critical-dim/30 px-3 py-2 text-xs text-status-critical">
          <ShieldAlert size={14} className="shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {error && !permissionDenied && (
        <div className="px-5 pt-3">
          <ErrorState message={error} onRetry={handleRefresh} />
        </div>
      )}

      {/* Device Table */}
      <div className="flex-1 overflow-auto p-5">
        {loadingInterfaces ? (
          <LoadingState message="Enumerating eligible local network interfaces…" />
        ) : discovering && devices.length === 0 ? (
          <LoadingState message="Scanning selected private subnet via bounded ARP…" />
        ) : filteredDevices.length === 0 ? (
          <EmptyState
            icon={Wifi}
            title={devices.length === 0 ? 'No devices discovered yet' : 'No matching devices'}
            description={
              devices.length === 0
                ? 'Select your active private network interface and click "Discover Devices" to inspect devices responding on your local LAN.'
                : 'Adjust your IP, MAC, hostname, or discovery source filter to view discovered devices.'
            }
          />
        ) : viewMode === 'topology' ? (
          <div className="ck-card p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2">
              <span className="text-xs font-semibold text-text-primary">
                Observed Local Subnet Topology ({displaySubnet})
              </span>
              <span className="font-mono text-[10px] text-text-muted">
                Derived strictly from observed ARP &amp; neighbor-table entries
              </span>
            </div>
            <div className="w-full overflow-x-auto">
              <svg viewBox="0 0 720 340" className="mx-auto h-72 w-full max-w-3xl" role="img" aria-label="Local network topology graph">
                {(() => {
                  const hub = filteredDevices.find((d) => d.is_gateway) || filteredDevices.find((d) => d.is_local_host) || filteredDevices[0];
                  const peers = filteredDevices.filter((d) => d.ip_address !== hub?.ip_address);
                  const cx = 360;
                  const cy = 170;
                  const radius = 125;
                  return (
                    <>
                      {peers.map((peer, idx) => {
                        const angle = (2 * Math.PI * idx) / Math.max(peers.length, 1) - Math.PI / 2;
                        const px = cx + radius * Math.cos(angle);
                        const py = cy + radius * Math.sin(angle);
                        const nodeStroke = peer.is_local_host ? '#10b981' : '#06b6d4';
                        return (
                          <g key={peer.ip_address}>
                            <line x1={cx} y1={cy} x2={px} y2={py} stroke="#334155" strokeWidth="1.5" strokeDasharray={peer.discovery_method === 'neighbor_table' ? '4 3' : undefined} />
                            <circle cx={px} cy={py} r="18" fill="#111a2e" stroke={nodeStroke} strokeWidth="2" />
                            <text x={px} y={py + 31} textAnchor="middle" fill="#f1f5f9" fontSize="10" fontFamily="JetBrains Mono, monospace">
                              {peer.ip_address}
                            </text>
                            <text x={px} y={py + 43} textAnchor="middle" fill="#94a3b8" fontSize="9">
                              {peer.is_local_host ? 'Local Host' : (peer.manufacturer !== 'Unknown' ? peer.manufacturer : 'Device')}
                            </text>
                          </g>
                        );
                      })}
                      {hub && (
                        <g>
                          <circle cx={cx} cy={cy} r="26" fill="#0c1322" stroke={hub.is_gateway ? '#3b82f6' : '#10b981'} strokeWidth="2.5" />
                          <text x={cx} y={cy + 3} textAnchor="middle" fill="#f1f5f9" fontSize="10" fontWeight="600" fontFamily="JetBrains Mono, monospace">
                            {hub.is_gateway ? 'GATEWAY' : 'HOST'}
                          </text>
                          <text x={cx} y={cy + 40} textAnchor="middle" fill="#f1f5f9" fontSize="10" fontFamily="JetBrains Mono, monospace">
                            {hub.ip_address}
                          </text>
                        </g>
                      )}
                    </>
                  );
                })()}
              </svg>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-border bg-bg-card/50">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border bg-bg-secondary/70 text-[11px] uppercase tracking-wider text-text-muted">
                  <th className="px-3 py-2.5">Device</th>
                  <th className="px-3 py-2.5">IP Address</th>
                  <th className="px-3 py-2.5">MAC Address</th>
                  <th className="px-3 py-2.5">Manufacturer</th>
                  <th className="px-3 py-2.5">Interface</th>
                  <th className="px-3 py-2.5">Last Seen</th>
                  <th className="px-3 py-2.5">Discovery Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {filteredDevices.map((dev) => {
                  const Icon = dev.is_gateway ? Router : dev.is_local_host ? Server : Laptop;
                  const roleBadgeCls = dev.is_local_host
                    ? 'border-accent-emerald/40 bg-accent-emerald-dim/40 text-accent-emerald'
                    : dev.is_gateway
                      ? 'border-sky-500/40 bg-sky-500/10 text-sky-300'
                      : 'border-border bg-bg-secondary text-text-muted';
                  return (
                    <tr key={`${dev.ip_address}-${dev.mac_address}`} className="hover:bg-bg-secondary/40">
                      <td className="px-3 py-2.5">
                        <div className="flex items-center gap-2">
                          <Icon size={14} className="shrink-0 text-accent-emerald" />
                          <div>
                            <div className="font-medium text-text-primary">
                              {dev.hostname && dev.hostname !== 'Unknown' ? dev.hostname : dev.ip_address}
                            </div>
                            <span className={`mt-0.5 inline-block rounded border px-1.5 py-0.5 text-[10px] ${roleBadgeCls}`}>
                              {dev.device_role || 'Discovered Device'}
                            </span>
                          </div>
                        </div>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-text-primary">{dev.ip_address}</td>
                      <td className="px-3 py-2.5 font-mono text-text-muted">{dev.mac_address || 'Unknown'}</td>
                      <td className="px-3 py-2.5 text-text-primary">{dev.manufacturer || 'Unknown'}</td>
                      <td className="px-3 py-2.5 font-mono text-text-muted">{dev.interface}</td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-text-muted">
                        {dev.last_seen ? new Date(dev.last_seen).toLocaleTimeString() : 'Unknown'}
                      </td>
                      <td className="px-3 py-2.5">
                        <span className="rounded border border-border bg-bg-secondary/70 px-2 py-0.5 font-mono text-[11px] text-text-primary">
                          {DISCOVERY_SOURCE_LABELS[dev.discovery_method] || dev.discovery_method}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
