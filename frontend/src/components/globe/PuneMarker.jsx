import React, { useRef } from 'react';
import * as THREE from 'three';
import { useFrame } from '@react-three/fiber';
import { Html } from '@react-three/drei';
import { EARTH_RADIUS, PUNE_COORDS, latLonToVector3 } from './globeUtils';

export default function PuneMarker() {
  const pulseRef = useRef();

  // Position on the surface of the sphere
  const markerPos = React.useMemo(() => {
    return latLonToVector3(PUNE_COORDS.lat, PUNE_COORDS.lon, EARTH_RADIUS * 1.004);
  }, []);

  useFrame((_, delta) => {
    if (pulseRef.current) {
      pulseRef.current.userData.time = (pulseRef.current.userData.time || 0) + delta * 3.5;
      const scale = 1 + Math.sin(pulseRef.current.userData.time) * 0.35;
      pulseRef.current.scale.set(scale, scale, scale);
    }
  });

  return (
    <group position={markerPos}>
      {/* Base pin point */}
      <mesh>
        <sphereGeometry args={[0.016, 16, 16]} />
        <meshBasicMaterial color="#19E6A0" />
      </mesh>

      {/* Pulsing ring indicator */}
      <mesh ref={pulseRef}>
        <ringGeometry args={[0.024, 0.038, 24]} />
        <meshBasicMaterial
          color="#19E6A0"
          transparent
          opacity={0.65}
          side={THREE.DoubleSide}
          depthWrite={false}
        />
      </mesh>

      {/* HTML Annotation label */}
      <Html
        position={[0, 0.045, 0]}
        center
        distanceFactor={3.2}
        zIndexRange={[100, 0]}
        style={{ pointerEvents: 'none' }}
      >
        <div className="flex flex-col items-center select-none pointer-events-none">
          <div className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-bg-card/90 border border-accent-emerald/40 shadow-glow-sm backdrop-blur-xs">
            <span className="w-1.5 h-1.5 rounded-full bg-accent-emerald status-dot-live" />
            <span className="font-mono text-[9px] font-bold text-accent-emerald tracking-wider">
              {PUNE_COORDS.name}
            </span>
          </div>
          <div className="mt-0.5 font-mono text-[8px] text-text-muted bg-bg-primary/80 px-1 rounded">
            {PUNE_COORDS.lat}° N, {PUNE_COORDS.lon}° E
          </div>
        </div>
      </Html>
    </group>
  );
}
