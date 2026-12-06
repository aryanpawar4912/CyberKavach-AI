import api from './api';

export const modelService = {
  async list() { return (await api.get('/models/')).data; },
  async metrics(config = {}) { return (await api.get('/models/metrics/', config)).data; },
  async benchmarkStatus(config = {}) { return (await api.get('/models/benchmark-status/', config)).data; },
  async train(datasetId, modelName) {
    return (await api.post('/models/train/', { dataset_id: datasetId, model_name: modelName })).data;
  },
};

export const alertService = {
  async list(params = {}, config = {}) { return (await api.get('/alerts/', { ...config, params })).data; },
  async get(id, config = {}) { return (await api.get(`/alerts/${id}/`, config)).data; },
  async update(id, data) { return (await api.patch(`/alerts/${id}/`, data)).data; },
  async statistics(params = {}, config = {}) { return (await api.get('/alerts/statistics/', { ...config, params })).data; },
  async assign(id, data) { return (await api.post(`/alerts/${id}/assign/`, data)).data; },
  async claim(id, data = {}) { return (await api.post(`/alerts/${id}/claim/`, data)).data; },
  async triage(id, data) { return (await api.post(`/alerts/${id}/triage/`, data)).data; },
  async addNotes(id, data) { return (await api.post(`/alerts/${id}/notes/`, data)).data; },
  async history(id, config = {}) { return (await api.get(`/alerts/${id}/history/`, config)).data; },
  async analysts(config = {}) { return (await api.get('/alerts/analysts/', config)).data; },
  async fromDetection(data) { return (await api.post('/alerts/from-detection/', data)).data; },
};

export const incidentService = {
  async list(params = {}) { return (await api.get('/incidents/', { params })).data; },
  async get(id) { return (await api.get(`/incidents/${id}/`)).data; },
  async create(data) { return (await api.post('/incidents/', data)).data; },
  async update(id, data) { return (await api.patch(`/incidents/${id}/`, data)).data; },
};

export const networkService = {
  async topology(params = {}, config = {}) { return (await api.get('/network/topology/', { ...config, params })).data; },
  async nodeDetail(id) { return (await api.get(`/network/nodes/${id}/`)).data; },
  async monitorStatus(config = {}) { return (await api.get('/network/monitor/status/', config)).data; },
  async queueMetrics(config = {}) { return (await api.get('/network/monitor/queue-metrics/', config)).data; },
};

export const reportService = {
  async summary(params = {}) { return (await api.get('/reports/summary/', { params })).data; },
  async export(params = {}) { return (await api.get('/reports/export/', { params, responseType: 'blob' })).data; },
};

export const auditService = {
  async list(params = {}) { return (await api.get('/audit/logs/', { params })).data; },
};

export const healthService = {
  async check(config = {}) { return (await api.get('/health/', config)).data; },
};

export const explainabilityService = {
  async getDetectionExplanation(id, params = {}, config = {}) {
    return (await api.get(`/explainability/detections/${id}/`, { ...config, params })).data;
  },
};

export const correlationService = {
  async getEvidence(detectionId, config = {}) {
    return (await api.get(`/detection/${detectionId}/correlation-evidence/`, config)).data;
  },
  async getStatus(config = {}) {
    return (await api.get('/detection/correlation-status/', config)).data;
  },
};

export const anomalyService = {
  async listModels(params = {}, config = {}) {
    return (await api.get('/anomaly-detection/models/', { ...config, params })).data;
  },
  async getModel(id, config = {}) {
    return (await api.get(`/anomaly-detection/models/${id}/`, config)).data;
  },
  async train(payload) {
    return (await api.post('/anomaly-detection/train/', payload)).data;
  },
  async evaluate(payload) {
    return (await api.post('/anomaly-detection/evaluate/', payload)).data;
  },
  async predict(payload) {
    return (await api.post('/anomaly-detection/predict/', payload)).data;
  },
};
