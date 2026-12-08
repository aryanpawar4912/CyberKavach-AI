import React, { useEffect, useState, useCallback, useMemo } from 'react';
import {
  Maximize2, Minimize2, Search, RefreshCw, Server, Wifi, X, Radar, AlertTriangle, Info
} from 'lucide-react';
import SubnetTopologyGraph from '../components/network/SubnetTopologyGraph';
import ConnectedDevicesPanel from '../components/network/ConnectedDevicesPanel';
import { EmptyState, ErrorState, LoadingState } from '../components/common/States';
import { networkService } from '../services/otherServices';

export default function NetworkMonitor() {
  const [activeTab, setActiveTab] = useState('devices');
  const [search, setSearch] = useState('');
  const [fullscreen, setFullscreen] = useState(false);
  const [selectedNode, setSelectedNode] = useState(null);

  // Local Subnet Discovery State (Read-only on load; explicit scan on Discover Devices)
  const [interfaces, setInterfaces] = useState([]);
  const [selectedInterface, setSelectedInterface] = useState('');
  const [statusData, setStatusData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [discovering, setDiscovering] = useState(false);
  const [error, setError] = useState('');

  const loadDiscoveryState = useCallback(async (signal) => {
    setLoading(true);
    setError('');
    try {
      const [ifaceRes, statusRes] = await Promise.all([
        networkService.deviceInterfaces({ signal }),
        networkService.deviceStatus({ signal }),
      ]);
      const ifaceList = ifaceRes?.interfaces || [];
      setInterfaces(ifaceList);
      setStatusData(statusRes || null);
      const candidate =
        statusRes?.selected_interface ||
        ifaceRes?.default_interface ||
        (ifaceList[0]?.name || '');
      const validPreferred = ifaceList.some((i) => i.name === candidate)
        ? candidate
        : (ifaceList[0]?.name || '');
      setSelectedInterface(validPreferred);
    } catch (err) {
      if (err.code !== 'ERR_CANCELED') {
        setError(err.response?.data?.error || 'Could not load local network interfaces or discovery status.');
      }
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    loadDiscoveryState(controller.signal);
    return () => controller.abort();
  }, [loadDiscoveryState]);

  const handleRefresh = async () => {
    setRefreshing(true);
    setError('');
    try {
      const [ifaceRes, statusRes] = await Promise.all([
        networkService.deviceInterfaces(),
        networkService.deviceStatus(),
      ]);
      const ifaceList = ifaceRes?.interfaces || [];
      setInterfaces(ifaceList);
      setStatusData(statusRes || null);
    } catch (err) {
      setError(err.response?.data?.error || 'Could not refresh observed subnet topology.');
    } finally {
      setRefreshing(false);
    }
  };

  const handleDiscover = async () => {
    setDiscovering(true);
    setError('');
    try {
      const payload = selectedInterface ? { interface: selectedInterface } : {};
      const result = await networkService.discoverDevices(payload, { timeout: 15000 });
      setStatusData(result);
      setSelectedNode(null);
    } catch (err) {
      if (err.code === 'ECONNABORTED') {
        setError('Discovery request timed out while waiting for local ARP responses.');
      } else if (err.response?.status === 403) {
        setError('Only authorized Investigators can initiate active local network discovery scans.');
      } else {
        setError(err.response?.data?.error || 'Local device discovery failed.');
      }
    } finally {
      setDiscovering(false);
    }
  };

  const activeIfaceMeta = useMemo(
    () => interfaces.find((i) => i.name === selectedInterface) || null,
    [interfaces, selectedInterface]
  );

  const devices = statusData?.devices || [];
  const displaySubnet = statusData?.subnet || activeIfaceMeta?.subnet || 'No Active Subnet';
  const displayLocalIp = statusData?.local_ipv4 || activeIfaceMeta?.local_ipv4 || 'Unavailable';
  const displayGateway = statusData?.default_gateway || activeIfaceMeta?.default_gateway || 'Unavailable';
  const displayLastScan = statusData?.last_scan_at
    ? new Date(statusData.last_scan_at).toLocaleString()
    : 'Not discovered yet';
  const scanStatus = discovering ? 'scanning' : (statusData?.status || 'idle');

  const hasRenderableTopology =
    devices.length > 0 ||
    displayLocalIp !== 'Unavailable' ||
    displayGateway !== 'Unavailable';

  return (
    <div className={`flex flex-col overflow-hidden bg-bg-primary text-text-primary ${fullscreen ? 'fixed inset-0 z-50 h-screen w-screen' : 'h-full'}`}>
      {/* Top-level section switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-bg-secondary/60 px-4 sm:px-5 py-2">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setActiveTab('devices')}
            className={`flex items-center gap-1.5 rounded border px-3 py-1.5 text-xs font-medium transition cursor-pointer ${
              activeTab === 'devices'
                ? 'border-accent-emerald/50 bg-accent-emerald-dim/50 text-accent-emerald'
                : 'border-border bg-bg-card text-text-muted hover:text-text-primary'
            }`}
          >
            <Wifi size={13} />
            <span>MY CONNECTED NETWORK DEVICES</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('flows')}
            className={`flex items-center gap-1.5 rounded border px-3 py-1.5 text-xs font-medium transition cursor-pointer ${
              activeTab === 'flows'
                ? 'border-accent-emerald/50 bg-accent-emerald-dim/50 text-accent-emerald'
                : 'border-border bg-bg-card text-text-muted hover:text-text-primary'
            }`}
          >
            <Server size={13} />
            <span>Observed Local Subnet Topology</span>
          </button>
        </div>
        <span className="font-mono text-[10px] text-text-muted">
          LIVE LOCAL LAN DISCOVERY · RFC1918 ARP / OS NEIGHBOR TABLE
        </span>
      </div>

      {activeTab === 'devices' ? (
        <ConnectedDevicesPanel />
      ) : (
        <>
          <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-bg-secondary/30 px-4 sm:px-5 py-3">
            <div className="min-w-0">
              <h1 className="text-base font-semibold text-white">
                Observed Local Subnet Topology ({displaySubnet})
              </h1>
              <p className="text-2xs text-text-muted">
                Derived strictly from observed ARP &amp; neighbor-table entries
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <label className="flex flex-wrap items-center gap-1.5 text-xs text-text-muted">
                <span className="whitespace-nowrap">Interface:</span>
                <select
                  aria-label="Select active network interface"
                  value={selectedInterface}
                  onChange={(e) => setSelectedInterface(e.target.value)}
                  disabled={loading || discovering || interfaces.length === 0}
                  className="max-w-[230px] rounded border border-border bg-bg-card px-2 py-1 text-xs font-mono text-text-primary"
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
                disabled={discovering || loading || !selectedInterface}
                className="ck-btn-primary flex items-center gap-1.5 rounded border border-accent-emerald/50 bg-accent-emerald-dim/60 px-3 py-1.5 text-xs font-medium text-accent-emerald hover:bg-accent-emerald-dim disabled:opacity-50 cursor-pointer whitespace-nowrap"
              >
                <Radar size={13} className={discovering ? 'animate-spin' : ''} />
                <span>{discovering ? 'Discovering…' : 'Discover Devices'}</span>
              </button>

              <button
                type="button"
                onClick={handleRefresh}
                disabled={refreshing || discovering}
                className="ck-btn flex items-center gap-1.5 text-xs whitespace-nowrap cursor-pointer"
              >
                <RefreshCw size={12} className={refreshing ? 'animate-spin' : ''} />
                <span>Refresh</span>
              </button>

              <div className="flex items-center gap-1.5 rounded border border-border bg-bg-card px-2.5 py-1 text-xs">
                <Search size={12} className="text-text-muted shrink-0" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter IP, MAC, vendor…"
                  className="w-32 sm:w-40 bg-transparent text-xs text-text-primary outline-none"
                />
                {search && (
                  <button type="button" onClick={() => setSearch('')} aria-label="Clear search">
                    <X size={12} />
                  </button>
                )}
              </div>

              <button
                type="button"
                onClick={() => setFullscreen(!fullscreen)}
                className="ck-btn p-1.5 cursor-pointer"
                title={fullscreen ? 'Exit fullscreen' : 'Enter fullscreen'}
                aria-label={fullscreen ? 'Exit fullscreen' : 'Enter fullscreen'}
              >
                {fullscreen ? <Minimize2 size={13} /> : <Maximize2 size={13} />}
              </button>
            </div>
          </header>

          {/* Subnet & Scan Metadata Strip */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-bg-secondary/70 px-4 sm:px-5 py-2 text-[11px] font-mono text-text-muted">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <span>Subnet: <strong className="text-white">{displaySubnet}</strong></span>
              <span>Gateway: <strong className="text-[#F5B942]">{displayGateway}</strong></span>
              <span>Local IP: <strong className="text-[#19E6A0]">{displayLocalIp}</strong></span>
              <span>Observed Devices: <strong className="text-white">{devices.length}</strong></span>
              <span>Status: <strong className="text-white uppercase">{scanStatus}</strong></span>
            </div>
            <span>Last Discovered: <strong className="text-text-primary">{displayLastScan}</strong></span>
          </div>

          {/* Honest Discovery Coverage Note */}
          <div className="flex items-start gap-2 border-b border-border bg-[#0E1512] px-4 sm:px-5 py-2 text-[11px] text-[#A4B8AC]">
            <Info size={13} className="mt-0.5 shrink-0 text-[#35C7B8]" />
            <span>
              Only devices observed through ARP and the operating-system neighbor table are displayed. This may not include every device connected to the network.
            </span>
          </div>

          {error && (
            <div className="mx-4 mt-3 flex items-center gap-2 rounded border border-status-critical/40 bg-status-critical-dim/40 px-3 py-2 text-xs text-status-critical">
              <AlertTriangle size={14} className="shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex flex-1 flex-col lg:flex-row gap-3 overflow-hidden p-3">
            <div className="relative flex flex-1 flex-col overflow-hidden rounded-lg border border-[#1E2E28] bg-[#0A100D] min-h-[340px]">
              <div className="flex items-center justify-between border-b border-[#1E2E28] bg-[#0E1512]/80 px-3.5 py-2">
                <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-white">
                  Local Network Topology Graph
                </h2>
                <span className="font-mono text-[10px] text-[#718279]">
                  {devices.length > 0 ? `${devices.length} device(s) observed` : 'Awaiting discovery scan'}
                </span>
              </div>

              <div className="relative flex-1 min-h-[300px]">
                {loading ? (
                  <LoadingState message="Loading local network interfaces…" />
                ) : !hasRenderableTopology ? (
                  <EmptyState
                    icon={Server}
                    title="No local subnet topology observed yet"
                    description='Select an active private network interface and click "Discover Devices" to inspect ARP and neighbor-table entries.'
                  />
                ) : (
                  <SubnetTopologyGraph
                    devices={devices}
                    meta={{
                      default_gateway: displayGateway !== 'Unavailable' ? displayGateway : null,
                      local_ipv4: displayLocalIp !== 'Unavailable' ? displayLocalIp : null,
                      selected_interface: selectedInterface || statusData?.selected_interface || null,
                      last_scan_at: statusData?.last_scan_at || null,
                    }}
                    searchQuery={search}
                    onSelectNode={setSelectedNode}
                  />
                )}
              </div>
            </div>

            {selectedNode && (
              <aside className="w-full lg:w-80 shrink-0 overflow-y-auto rounded-lg border border-[#1E2E28] bg-[#101714] p-4 max-h-72 lg:max-h-none">
                <div className="mb-4 flex items-center justify-between border-b border-border pb-3">
                  <div className="flex items-center gap-2 min-w-0">
                    <Server size={16} className="text-accent-emerald shrink-0" />
                    <div className="min-w-0">
                      <h2 className="text-sm font-semibold text-white truncate">
                        {selectedNode.data.hostname || selectedNode.data.ip_address}
                      </h2>
                      <span className="font-mono text-2xs text-text-muted">
                        {selectedNode.data.ip_address}
                      </span>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedNode(null)}
                    aria-label="Close device details"
                    className="p-1 text-text-muted hover:text-white cursor-pointer"
                  >
                    <X size={15} />
                  </button>
                </div>
                <dl className="space-y-2.5 text-xs font-mono">
                  <div className="flex justify-between gap-3">
                    <dt className="text-text-muted">IP Address</dt>
                    <dd className="text-white">{selectedNode.data.ip_address || 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="text-text-muted">MAC Address</dt>
                    <dd className="text-white break-all text-right">{selectedNode.data.mac_address || 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="text-text-muted">Manufacturer</dt>
                    <dd className="text-white text-right">{selectedNode.data.manufacturer || 'Unknown'}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="text-text-muted">Interface</dt>
                    <dd className="text-white">{selectedNode.data.interface_name || selectedInterface || 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="text-text-muted">Discovery Source</dt>
                    <dd className="text-[#35C7B8]">{selectedNode.data.discovery_method || 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="text-text-muted">Last Observed</dt>
                    <dd className="text-white text-right">
                      {selectedNode.data.last_seen_at
                        ? new Date(selectedNode.data.last_seen_at).toLocaleString()
                        : 'Unavailable'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="text-text-muted">Gateway Status</dt>
                    <dd className={selectedNode.data.is_gateway ? 'text-[#F5B942] font-bold' : 'text-text-secondary'}>
                      {selectedNode.data.is_gateway ? 'Yes (Default Gateway)' : 'No'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="text-text-muted">Discovery Status</dt>
                    <dd className="text-[#19E6A0] capitalize">{selectedNode.data.status || 'observed'}</dd>
                  </div>
                </dl>
              </aside>
            )}
          </div>
        </>
      )}
    </div>
  );
}
