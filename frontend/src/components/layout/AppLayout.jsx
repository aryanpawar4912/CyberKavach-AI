import React from 'react';
import { Outlet } from 'react-router-dom';
import Sidebar from './Sidebar';
import Topbar from './Topbar';

export default function AppLayout() {
  return (
    <div className="soc-shell flex h-screen w-screen overflow-hidden bg-bg-primary text-text-primary">
      <Sidebar />
      <div className="flex flex-col flex-1 min-w-0 overflow-hidden">
        <Topbar />
        <main className="soc-main-surface flex-1 overflow-y-auto overflow-x-hidden bg-bg-primary text-text-primary">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
