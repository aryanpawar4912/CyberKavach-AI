import api from './api';

export const adminService = {
  async getOverview() {
    const res = await api.get('/admin/overview/');
    return res.data;
  },

  async getUsers(params = {}) {
    const res = await api.get('/admin/users/', { params });
    return res.data;
  },

  async getUserStats() {
    const res = await api.get('/admin/users/stats/');
    return res.data;
  },

  async toggleUserStatus(userId, isActive) {
    const res = await api.post(`/admin/users/${userId}/toggle-status/`, { is_active: isActive });
    return res.data;
  },

  async getInvitations(params = {}) {
    const res = await api.get('/admin/invitations/', { params });
    return res.data;
  },

  async createInvitation(data) {
    const res = await api.post('/admin/invitations/create/', data);
    return res.data;
  },

  async revokeInvitation(invitationId) {
    const res = await api.post(`/admin/invitations/${invitationId}/revoke/`);
    return res.data;
  },

  async getDatasets(params = {}) {
    const res = await api.get('/admin/datasets/', { params });
    return res.data;
  },

  async getSystemHealth() {
    const res = await api.get('/admin/system-health/');
    return res.data;
  },

  async getSettings() {
    const res = await api.get('/admin/settings/');
    return res.data;
  },

  async updateSetting(key, value) {
    const res = await api.patch('/admin/settings/', { key, value });
    return res.data;
  },

  async getAuditLogs(params = {}) {
    const res = await api.get('/audit/logs/', { params });
    return res.data;
  },

  async getModels() {
    const res = await api.get('/models/');
    return res.data;
  },

  async retrainModel(modelId, data = {}) {
    const res = await api.post('/models/train/', data);
    return res.data;
  },

  async getGovernanceModels() {
    const res = await api.get('/model-governance/models/');
    return res.data;
  },

  async getActiveDeployment() {
    const res = await api.get('/model-governance/deployment/');
    return res.data;
  },

  async getDeploymentHistory() {
    const res = await api.get('/model-governance/history/');
    return res.data;
  },

  async verifyGovernanceModel(id) {
    const res = await api.post(`/model-governance/models/${id}/verify/`);
    return res.data;
  },

  async approveGovernanceModel(id, payload = {}) {
    const res = await api.post(`/model-governance/models/${id}/approve/`, payload);
    return res.data;
  },

  async rejectGovernanceModel(id, payload) {
    const res = await api.post(`/model-governance/models/${id}/reject/`, payload);
    return res.data;
  },

  async activateGovernanceModel(id, payload = {}) {
    const res = await api.post(`/model-governance/models/${id}/activate/`, payload);
    return res.data;
  },

  async rollbackDeployment(payload) {
    const res = await api.post('/model-governance/rollback/', payload);
    return res.data;
  },

  async listBackups() {
    const res = await api.get('/admin/backups/');
    return res.data;
  },

  async createBackup(includeArtifacts = false) {
    const res = await api.post('/admin/backups/create/', { include_artifacts: includeArtifacts });
    return res.data;
  },

  async verifyBackup(backupId) {
    const res = await api.post(`/admin/backups/${encodeURIComponent(backupId)}/verify/`);
    return res.data;
  },

  async downloadBackup(backupId) {
    const res = await api.get(`/admin/backups/${encodeURIComponent(backupId)}/download/`, {
      responseType: 'blob',
    });
    return res.data;
  },

  async validateBackupRestore(backupId) {
    const res = await api.post(`/admin/backups/${encodeURIComponent(backupId)}/restore-validate/`, {
      confirm_isolated_validation: true,
    });
    return res.data;
  },

  async getBackupRetention() {
    const res = await api.get('/admin/backups/retention/');
    return res.data;
  },

  async updateBackupRetention(payload) {
    const res = await api.patch('/admin/backups/retention/', payload);
    return res.data;
  },

  async pruneBackups({ dryRun = true, confirmPrune = false } = {}) {
    const res = await api.post('/admin/backups/retention/prune/', {
      dry_run: dryRun,
      confirm_prune: confirmPrune,
    });
    return res.data;
  },
};

export default adminService;
