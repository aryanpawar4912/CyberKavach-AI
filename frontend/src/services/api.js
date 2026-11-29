import axios from 'axios';

const BASE_URL = import.meta.env.VITE_API_BASE_URL || '/api/v1';

const api = axios.create({
  baseURL: BASE_URL,
  timeout: 60000,
  withCredentials: true,
  headers: { 'Content-Type': 'application/json' },
});

// Attach JWT token
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('ck_access_token');
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

// Handle 401 → redirect to login if not already on an auth screen
api.interceptors.response.use(
  (res) => res,
  (err) => {
    if (err.response?.status === 401) {
      const path = window.location.pathname;
      const isPublicAuthPage =
        path === '/login' ||
        path === '/signup' ||
        path === '/forgot-password' ||
        path.startsWith('/reset-password') ||
        path.startsWith('/invitation');

      if (!isPublicAuthPage) {
        localStorage.removeItem('ck_access_token');
        localStorage.removeItem('ck_refresh_token');
        window.location.href = '/login';
      }
    }
    return Promise.reject(err);
  }
);

export default api;
