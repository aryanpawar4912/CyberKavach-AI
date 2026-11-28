import * as THREE from 'three';

export const EARTH_RADIUS = 1.0;

export const PUNE_COORDS = {
  name: 'PUNE',
  region: 'Maharashtra, India',
  lat: 18.5204,
  lon: 73.8567,
};

const DEG2RAD = Math.PI / 180;

/**
 * Converts geographic latitude and longitude (degrees) to a 3D point on a sphere
 * matching Three.js SphereGeometry UV mapping (u = (lon + 180) / 360).
 */
export function latLonToVector3(lat, lon, radius = EARTH_RADIUS) {
  const theta = (90 - lat) * DEG2RAD;
  const phi = (lon + 180) * DEG2RAD;

  const x = -radius * Math.sin(theta) * Math.cos(phi);
  const y = radius * Math.cos(theta);
  const z = radius * Math.sin(theta) * Math.sin(phi);

  return new THREE.Vector3(x, y, z);
}

/**
 * Creates a smooth elevated 3D Catmull-Rom curve between two geographic coordinates.
 */
export function createArcCurve(startLat, startLon, endLat, endLon, radius = EARTH_RADIUS, altitude = 0.22) {
  const start = latLonToVector3(startLat, startLon, radius);
  const end = latLonToVector3(endLat, endLon, radius);
  const distance = start.distanceTo(end);
  const peakAltitude = radius + Math.max(0.08, Math.min(altitude, distance * 0.32));

  const points = [];
  const segments = 32;
  for (let i = 0; i <= segments; i += 1) {
    const t = i / segments;
    const point = new THREE.Vector3().lerpVectors(start, end, t).normalize();
    const elevation = radius + Math.sin(Math.PI * t) * (peakAltitude - radius);
    point.multiplyScalar(elevation);
    points.push(point);
  }

  return new THREE.CatmullRomCurve3(points);
}

/**
 * Illustrative global network arcs (purely decorative, non-telemetry).
 */
export const ILLUSTRATIVE_ARCS = [
  { id: 'arc-pune-lon', from: [18.52, 73.86], to: [51.51, -0.13] },
  { id: 'arc-pune-sgp', from: [18.52, 73.86], to: [1.35, 103.82] },
  { id: 'arc-pune-tok', from: [18.52, 73.86], to: [35.68, 139.69] },
  { id: 'arc-lon-nyc', from: [51.51, -0.13], to: [40.71, -74.01] },
  { id: 'arc-nyc-sfo', from: [40.71, -74.01], to: [37.77, -122.42] },
  { id: 'arc-sgp-syd', from: [1.35, 103.82], to: [-33.87, 151.21] },
  { id: 'arc-fra-jnb', from: [50.11, 8.68], to: [-26.2, 28.04] },
  { id: 'arc-nyc-gru', from: [40.71, -74.01], to: [-23.55, -46.63] },
];

/**
 * Simplified, recognizable continent polygons in [lon, lat] degrees.
 */
const CONTINENT_POLYGONS = [
  // North America
  [
    [-168, 65], [-162, 70], [-140, 70], [-125, 71], [-110, 74], [-95, 74],
    [-82, 70], [-78, 62], [-64, 60], [-55, 52], [-60, 46], [-67, 45],
    [-70, 41], [-76, 35], [-81, 30], [-80, 25], [-83, 29], [-90, 29],
    [-97, 26], [-96, 19], [-90, 21], [-87, 21], [-84, 15], [-83, 10],
    [-78, 8], [-80, 9], [-85, 11], [-92, 14], [-105, 19], [-110, 24],
    [-117, 32], [-124, 40], [-124, 48], [-131, 54], [-140, 59], [-152, 60],
    [-162, 55], [-166, 60],
  ],
  // Greenland
  [
    [-52, 60], [-42, 60], [-32, 68], [-20, 76], [-26, 82], [-48, 82],
    [-68, 77], [-58, 70], [-52, 65],
  ],
  // South America
  [
    [-78, 9], [-72, 12], [-62, 10], [-52, 5], [-49, 0], [-35, -6],
    [-38, -13], [-41, -22], [-48, -28], [-53, -34], [-62, -40], [-66, -47],
    [-68, -54], [-74, -52], [-75, -43], [-71, -30], [-70, -18], [-77, -12],
    [-81, -5], [-79, 2],
  ],
  // Europe (mainland)
  [
    [-9, 37], [-9, 43], [-2, 43], [-4, 48], [2, 51], [8, 54], [9, 58],
    [5, 61], [12, 67], [20, 70], [29, 71], [32, 69], [28, 60], [22, 60],
    [18, 55], [14, 54], [20, 55], [24, 58], [28, 60], [32, 50], [30, 46],
    [28, 41], [23, 38], [20, 39], [18, 40], [16, 38], [12, 42], [9, 44],
    [5, 43], [0, 39], [-5, 36],
  ],
  // Great Britain & Ireland
  [[-6, 50], [1, 51], [1, 53], [-2, 58], [-6, 58], [-5, 54]],
  [[-10, 52], [-6, 52], [-6, 55], [-10, 54]],
  // Africa
  [
    [-17, 15], [-16, 22], [-13, 28], [-6, 36], [10, 37], [12, 33], [24, 32],
    [32, 31], [34, 27], [40, 16], [43, 12], [51, 12], [49, 5], [41, -2],
    [40, -10], [35, -20], [32, -26], [28, -33], [18, -35], [15, -26],
    [12, -16], [12, -6], [9, 4], [2, 6], [-8, 5], [-14, 10],
  ],
  // Madagascar
  [[44, -25], [47, -25], [50, -16], [49, -12], [44, -17]],
  // Asia (including Middle East, India, SE Asia, East Asia, Siberia)
  [
    [28, 41], [36, 37], [35, 31], [34, 28], [43, 13], [52, 16], [59, 22],
    [56, 26], [51, 26], [49, 30], [56, 27], [62, 25], [68, 23],
    [72, 20], [74, 15], [77, 8], [80, 13], [85, 19], [89, 22],
    [92, 21], [96, 16], [98, 10], [103, 2], [104, 10], [109, 13],
    [108, 21], [114, 22], [120, 26], [122, 31], [120, 35], [122, 38],
    [126, 38], [129, 35], [129, 41], [135, 44], [141, 52], [138, 57],
    [148, 60], [160, 60], [162, 55], [172, 61], [178, 66], [165, 69],
    [140, 73], [115, 74], [95, 77], [75, 73], [60, 70], [45, 68],
    [32, 69], [30, 55], [34, 46], [40, 44], [40, 41],
  ],
  // Japan
  [[130, 31], [135, 34], [140, 36], [141, 41], [145, 44], [141, 45], [138, 39], [132, 34]],
  // Sumatra & Java
  [[95, 5], [104, -1], [106, -6], [114, -8], [106, -7], [98, 1]],
  // Borneo
  [[109, -3], [117, -3], [119, 5], [115, 6], [110, 1]],
  // Philippines
  [[120, 14], [122, 18], [126, 9], [122, 7]],
  // Australia
  [
    [114, -22], [122, -17], [130, -12], [136, -12], [137, -15], [142, -11],
    [146, -18], [153, -26], [151, -34], [146, -39], [138, -36], [129, -32],
    [115, -34], [113, -26],
  ],
  // New Zealand
  [[167, -46], [172, -41], [178, -37], [174, -42], [170, -46]],
  // Antarctica (subtle polar cap)
  [
    [-180, -72], [-120, -74], [-60, -66], [-40, -75], [0, -70],
    [60, -68], [120, -67], [170, -72], [180, -72], [180, -90], [-180, -90],
  ],
];

/**
 * Generates a deterministic procedural equirectangular Earth CanvasTexture
 * with dark blue-green oceans, recognizable continent silhouettes, and a subtle grid.
 */
export function createEarthTexture() {
  const width = 2048;
  const height = 1024;
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');

  // Tactical ocean base with improved visibility
  const oceanGrad = ctx.createLinearGradient(0, 0, 0, height);
  oceanGrad.addColorStop(0, '#091613');
  oceanGrad.addColorStop(0.5, '#0B1B17');
  oceanGrad.addColorStop(1, '#081411');
  ctx.fillStyle = oceanGrad;
  ctx.fillRect(0, 0, width, height);

  // Subtle bathymetric bands
  ctx.fillStyle = 'rgba(25, 230, 160, 0.035)';
  for (let y = 0; y < height; y += 8) {
    if ((y / 8) % 2 === 0) {
      ctx.fillRect(0, y, width, 2);
    }
  }

  const lonToX = (lon) => ((lon + 180) / 360) * width;
  const latToY = (lat) => ((90 - lat) / 180) * height;

  // Fine geographic graticule baked softly into texture
  ctx.strokeStyle = 'rgba(53, 199, 184, 0.14)';
  ctx.lineWidth = 1;
  for (let lon = -180; lon <= 180; lon += 15) {
    const x = lonToX(lon);
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, height);
    ctx.stroke();
  }
  for (let lat = -75; lat <= 75; lat += 15) {
    const y = latToY(lat);
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }

  // Equator accent
  ctx.strokeStyle = 'rgba(25, 230, 160, 0.32)';
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  ctx.moveTo(0, latToY(0));
  ctx.lineTo(width, latToY(0));
  ctx.stroke();

  // Draw continents with clear landmass and crisp emerald edge contrast
  CONTINENT_POLYGONS.forEach((poly) => {
    ctx.beginPath();
    poly.forEach(([lon, lat], idx) => {
      const x = lonToX(lon);
      const y = latToY(lat);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.closePath();

    // Landmass fill - tactical dark emerald
    ctx.fillStyle = '#173C2D';
    ctx.fill();

    // Luminous emerald continent perimeter border
    ctx.strokeStyle = '#19E6A0';
    ctx.lineWidth = 1.8;
    ctx.stroke();
  });

  // Subtle tactical land stipple points for depth
  ctx.fillStyle = 'rgba(53, 199, 184, 0.28)';
  for (let lat = -60; lat <= 72; lat += 4) {
    for (let lon = -176; lon <= 176; lon += 4) {
      // Deterministic pseudo-random check
      const hash = Math.sin(lat * 12.9898 + lon * 78.233) * 43758.5453;
      if (hash - Math.floor(hash) > 0.68) {
        ctx.fillRect(lonToX(lon), latToY(lat), 1.8, 1.8);
      }
    }
  }

  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  texture.wrapS = THREE.RepeatWrapping;
  texture.wrapT = THREE.ClampToEdgeWrapping;
  texture.anisotropy = 4;
  texture.needsUpdate = true;

  return texture;
}

/**
 * Checks whether WebGL rendering is available in the current browser.
 */
export function isWebGLAvailable() {
  try {
    const canvas = document.createElement('canvas');
    return Boolean(
      window.WebGLRenderingContext &&
        (canvas.getContext('webgl2') || canvas.getContext('webgl') || canvas.getContext('experimental-webgl'))
    );
  } catch {
    return false;
  }
}
