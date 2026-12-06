import api from './api';

export const responseService = {
  getRecommendations: async () => (await api.get('/response/recommendations/')).data,
  createRecommendation: async (payload) => (await api.post('/response/recommendations/', payload)).data,
  runDryRun: async (payload) => (await api.post('/response/dry-run/', payload)).data,
  getActions: async () => (await api.get('/response/actions/')).data,
  approveAction: async (id, payload) => (await api.post(`/response/actions/${id}/approve/`, payload)).data,
  rejectAction: async (id, payload) => (await api.post(`/response/actions/${id}/reject/`, payload)).data,
  executeAction: async (id) => (await api.post(`/response/actions/${id}/execute/`, {})).data,
  rollbackAction: async (id, payload) => (await api.post(`/response/actions/${id}/rollback/`, payload)).data,
  getSessionSimulationResults: async (sessionId) =>
    (await api.get(`/response/sessions/${encodeURIComponent(sessionId)}/simulation-results/`)).data,
  simulateSessionEvent: async (sessionId, payload) =>
    (await api.post(`/response/sessions/${encodeURIComponent(sessionId)}/simulate-event/`, payload)).data,
};
