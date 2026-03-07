/**
 * Base class for application-specific errors with a machine-readable code.
 */
export class AppError extends Error {
  public readonly code: string;

  constructor(message: string, code: string) {
    super(message);
    this.name = this.constructor.name;
    this.code = code;
  }
}

/**
 * Thrown when a requested route does not exist.
 */
export class RouteNotFoundError extends AppError {
  constructor(id: string) {
    super(`Route not found: ${id}`, 'ROUTE_NOT_FOUND');
  }
}

/**
 * Thrown when a route path conflicts with an existing route.
 */
export class RouteConflictError extends AppError {
  constructor(path: string) {
    super(`Route with path "${path}" already exists`, 'ROUTE_CONFLICT');
  }
}
