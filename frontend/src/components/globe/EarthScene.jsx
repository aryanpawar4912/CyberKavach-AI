import React, { useRef, useEffect } from 'react';
import * as THREE from 'three';
import { Canvas, useFrame } from '@react-three/fiber';
import { OrbitControls, Stars } from '@react-three/drei';
import EarthMesh from './EarthMesh';
import EarthAtmosphere from './EarthAtmosphere';
import EarthGrid from './EarthGrid';
import NetworkArcs from './NetworkArcs';
import PuneMarker from './PuneMarker';
import { PUNE_COORDS } from './globeUtils';

function SceneContent({ autoSpin, userInteractingRef, resetTrigger, centerPuneTrigger }) {
  const globeGroupRef = useRef();
  const controlsRef = useRef();
  const prefersReducedMotionRef = useRef(false);

  useEffect(() => {
    if (typeof window !== 'undefined' && window.matchMedia) {
      const mediaQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
      prefersReducedMotionRef.current = mediaQuery.matches;
      const handler = (e) => {
        prefersReducedMotionRef.current = e.matches;
      };
      mediaQuery.addEventListener?.('change', handler);
      return () => mediaQuery.removeEventListener?.('change', handler);
    }
  }, []);

  const targetRotation = useRef({ active: false, x: 0, y: 0 });

  // Handle CENTER PUNE trigger
  useEffect(() => {
    if (centerPuneTrigger > 0 && globeGroupRef.current) {
      // Calculate rotation to place Pune in front of the default camera (facing +Z)
      // Longitude maps around Y axis: phi = (lon + 180) * deg2rad.
      // To bring it to face +Z (angle 0), rotate around Y by -(phi - PI/2)
      const targetY = -((PUNE_COORDS.lon + 90) * Math.PI) / 180;
      const targetX = (PUNE_COORDS.lat * Math.PI) / 180;

      targetRotation.current = {
        active: true,
        x: targetX * 0.4, // subtle tilt towards viewer
        y: targetY,
      };

      if (controlsRef.current) {
        controlsRef.current.reset();
      }
    }
  }, [centerPuneTrigger]);

  // Handle RESET VIEW trigger
  useEffect(() => {
    if (resetTrigger > 0) {
      targetRotation.current = {
        active: true,
        x: 0,
        y: 0,
      };
      if (controlsRef.current) {
        controlsRef.current.reset();
      }
    }
  }, [resetTrigger]);

  useFrame((_, delta) => {
    if (!globeGroupRef.current) return;

    // Smooth transition towards target rotation if active
    if (targetRotation.current.active) {
      globeGroupRef.current.rotation.y = THREE.MathUtils.lerp(
        globeGroupRef.current.rotation.y,
        targetRotation.current.y,
        0.08
      );
      globeGroupRef.current.rotation.x = THREE.MathUtils.lerp(
        globeGroupRef.current.rotation.x,
        targetRotation.current.x,
        0.08
      );

      if (
        Math.abs(globeGroupRef.current.rotation.y - targetRotation.current.y) < 0.005 &&
        Math.abs(globeGroupRef.current.rotation.x - targetRotation.current.x) < 0.005
      ) {
        targetRotation.current.active = false;
      }
    } else if (autoSpin && !userInteractingRef.current && !prefersReducedMotionRef.current) {
      // Delta-time based smooth rotation (roughly 0.1 rad/sec)
      globeGroupRef.current.rotation.y += delta * 0.12;
    }
  });

  return (
    <>
      <ambientLight intensity={0.7} color="#E0F2E9" />
      <directionalLight position={[5, 3.5, 4]} intensity={1.5} color="#E7F0EA" />
      <directionalLight position={[-4, -2.5, -3]} intensity={0.55} color="#19E6A0" />
      <pointLight position={[0, 4, 3]} intensity={0.4} color="#35C7B8" />

      {/* Restrained background stars */}
      <Stars radius={40} depth={20} count={350} factor={1.8} saturation={0} fade speed={0.5} />

      {/* 3D Earth Composite Group */}
      <group ref={globeGroupRef}>
        <EarthMesh />
        <EarthAtmosphere />
        <EarthGrid />
        <NetworkArcs />
        <PuneMarker />
      </group>

      <OrbitControls
        ref={controlsRef}
        enablePan={false}
        enableZoom={true}
        minDistance={1.8}
        maxDistance={4.5}
        rotateSpeed={0.65}
        zoomSpeed={0.75}
        enableDamping={true}
        dampingFactor={0.05}
        onStart={() => {
          userInteractingRef.current = true;
          targetRotation.current.active = false;
        }}
        onEnd={() => {
          // Pause auto-spin briefly, then resume after ~1.5s
          setTimeout(() => {
            userInteractingRef.current = false;
          }, 1500);
        }}
      />
    </>
  );
}

export default function EarthScene({ autoSpin, userInteractingRef, resetTrigger, centerPuneTrigger }) {
  return (
    <Canvas
      camera={{ position: [0, 0.4, 2.7], fov: 45 }}
      dpr={[1, 1.5]}
      gl={{
        antialias: true,
        alpha: true,
        powerPreference: 'high-performance',
      }}
      style={{
        width: '100%',
        height: '100%',
        background: 'transparent',
        touchAction: 'none',
      }}
    >
      <SceneContent
        autoSpin={autoSpin}
        userInteractingRef={userInteractingRef}
        resetTrigger={resetTrigger}
        centerPuneTrigger={centerPuneTrigger}
      />
    </Canvas>
  );
}
