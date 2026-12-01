export type ComponentState = 'ok' | 'error';

export interface ComponentCheck {
  status: ComponentState;
  detail?: string;
}

export interface HealthResponse {
  service: string;
  status: 'ok';
  environment: string;
  timestamp: string;
}

export interface ReadyResponse {
  service: string;
  status: 'ready' | 'degraded';
  environment: string;
  timestamp: string;
  checks: {
    d1: ComponentCheck;
    durableObjects: {
      lockCoordinator: ComponentCheck;
      riskWindow: ComponentCheck;
      auditCheckpoint: ComponentCheck;
    };
  };
}
