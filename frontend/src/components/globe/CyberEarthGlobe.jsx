import React, { useState, useRef, useEffect, Suspense } from 'react';
import GlobeControls from './GlobeControls';
import GlobeHUD from './GlobeHUD';
import GlobeFallback from './GlobeFallback';
import { isWebGLAvailable } from './globeUtils';

// Lazy-load the heavy 3D Scene containing Three.js and Fiber Canvas
const EarthScene = React.lazy(() => import('./EarthScene'));

export default function CyberEarthGlobe() {
  const [hasWebGL] = useState(() => isWebGLAvailable());
  const [autoSpin, setAutoSpin] = useState(true);
  const [resetTrigger, setResetTrigger] = useState(0);
  const [centerPuneTrigger, setCenterPuneTrigger] = useState(0);
  const [isVisible, setIsVisible] = useState(false);

  const containerRef = useRef();
  const userInteractingRef = useRef(false);

  // IntersectionObserver to load and render when viewport approaches
  useEffect(() => {
    if (!containerRef.current) return;
    const observer = new IntersectionObserver(
      (entries) => {
        const [entry] = entries;
        if (entry.isIntersecting) {
          setIsVisible(true);
        }
      },
      { rootMargin: '200px' }
    );

    observer.observe(containerRef.current);
    return () => observer.disconnect();
  }, []);

  const handleToggleAutoSpin = () => {
    setAutoSpin((prev) => !prev);
  };

  const handleResetView = () => {
    setResetTrigger((prev) => prev + 1);
  };

  const handleCenterPune = () => {
    setCenterPuneTrigger((prev) => prev + 1);
  };

  if (!hasWebGL) {
    return <GlobeFallback reason="WebGL context is not supported or hardware accelerated." />;
  }

  return (
    <div
      ref={containerRef}
      className="relative w-full h-[380px] sm:h-[440px] md:h-[480px] rounded-lg border border-border bg-bg-card overflow-hidden shadow-card select-none"
      style={{ isolation: 'isolate' }}
    >
      {/* 3D Scene Viewport with Suspense fallback */}
      {isVisible ? (
        <Suspense
          fallback={
            <div className="w-full h-full flex flex-col items-center justify-center bg-bg-card gap-2.5">
              <div className="w-7 h-7 border-2 border-border border-t-accent-emerald rounded-full animate-spin" />
              <span className="font-mono text-xs text-text-muted">
                Initializing Cyber Earth 3D Surface…
              </span>
            </div>
          }
        >
          <EarthScene
            autoSpin={autoSpin}
            userInteractingRef={userInteractingRef}
            resetTrigger={resetTrigger}
            centerPuneTrigger={centerPuneTrigger}
          />
        </Suspense>
      ) : (
        <div className="w-full h-full flex items-center justify-center bg-bg-card">
          <span className="font-mono text-xs text-text-muted">
            Standing by for telemetry link…
          </span>
        </div>
      )}

      {/* Head-up Display overlay */}
      <GlobeHUD webglStatus={hasWebGL ? 'ACTIVE' : 'OFFLINE'} autoSpin={autoSpin} />

      {/* Interactive Controls Overlay */}
      <div className="absolute top-12 right-3.5 z-20 pointer-events-auto">
        <GlobeControls
          autoSpin={autoSpin}
          onToggleAutoSpin={handleToggleAutoSpin}
          onResetView={handleResetView}
          onCenterPune={handleCenterPune}
        />
      </div>
    </div>
  );
}
