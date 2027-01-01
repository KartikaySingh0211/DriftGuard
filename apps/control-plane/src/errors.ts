/**
 * Safe HTTP error classes and global NestJS exception filter.
 *
 * Security invariants:
 *   - Responses contain strictly `{ errorCode, message, requestId }` (`SafeErrorEnvelope`).
 *   - Always sets `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
 *     `Referrer-Policy: no-referrer`, and `X-Frame-Options: DENY`.
 *   - Never leaks stack traces, PostgreSQL error messages/details/parameters,
 *     connection strings, secrets, or echoed request bodies.
 */

import { randomUUID } from "node:crypto";
import type { SafeErrorCode, SafeErrorEnvelope } from "@driftguard/contracts";
import {
  Catch,
  HttpException,
  Inject,
  type ArgumentsHost,
  type ExceptionFilter,
} from "@nestjs/common";
import type { Request, Response } from "express";
import { StructuredLogger, extractPgCode } from "./logger.js";

const requestIds = new WeakMap<object, string>();

export function setRequestId(req: object, requestId: string): void {
  requestIds.set(req, requestId);
}

export function getRequestId(req: object | undefined): string {
  if (req !== undefined) {
    const existing = requestIds.get(req);
    if (existing !== undefined) {
      return existing;
    }
  }
  return randomUUID();
}

export function applySecurityHeaders(res: Response): void {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
}

export class ControlPlaneHttpError extends Error {
  public readonly httpStatus: number;
  public readonly errorCode: SafeErrorCode;
  public readonly safeMessage: string;
  public readonly retryAfterSeconds?: number | undefined;

  public constructor(
    httpStatus: number,
    errorCode: SafeErrorCode,
    safeMessage: string,
    retryAfterSeconds?: number,
  ) {
    super(safeMessage);
    this.name = "ControlPlaneHttpError";
    this.httpStatus = httpStatus;
    this.errorCode = errorCode;
    this.safeMessage = safeMessage;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export function sendSafeErrorResponse(
  res: Response,
  httpStatus: number,
  errorCode: SafeErrorCode,
  message: string,
  requestId: string,
  retryAfterSeconds?: number,
): void {
  if (res.headersSent) {
    return;
  }
  applySecurityHeaders(res);
  if (httpStatus === 413) {
    res.setHeader("Connection", "close");
  }
  if (retryAfterSeconds !== undefined && Number.isFinite(retryAfterSeconds)) {
    res.setHeader("Retry-After", String(Math.max(1, Math.ceil(retryAfterSeconds))));
  }
  const envelope: SafeErrorEnvelope = {
    errorCode,
    message,
    requestId,
  };
  res.status(httpStatus).json(envelope);
}

function mapHttpExceptionStatus(status: number): {
  httpStatus: number;
  errorCode: SafeErrorCode;
  message: string;
} {
  switch (status) {
    case 400:
      return {
        httpStatus: 400,
        errorCode: "INVALID_PAYLOAD",
        message: "Invalid request.",
      };
    case 401:
      return {
        httpStatus: 401,
        errorCode: "UNAUTHORIZED",
        message: "Authentication is required.",
      };
    case 403:
      return {
        httpStatus: 403,
        errorCode: "FORBIDDEN",
        message: "Access denied.",
      };
    case 404:
      return {
        httpStatus: 404,
        errorCode: "NOT_FOUND",
        message: "Resource not found.",
      };
    case 413:
      return {
        httpStatus: 413,
        errorCode: "PAYLOAD_TOO_LARGE",
        message: "Request payload exceeds maximum allowed size.",
      };
    case 415:
      return {
        httpStatus: 415,
        errorCode: "UNSUPPORTED_MEDIA_TYPE",
        message: "Unsupported media type.",
      };
    case 422:
      return {
        httpStatus: 422,
        errorCode: "POLICY_VIOLATION",
        message: "Request violates policy invariants.",
      };
    case 429:
      return {
        httpStatus: 429,
        errorCode: "RATE_LIMITED",
        message: "Rate limit exceeded. Retry later.",
      };
    default:
      if (status >= 400 && status < 500) {
        return {
          httpStatus: status,
          errorCode: "INVALID_PAYLOAD",
          message: "Request could not be processed.",
        };
      }
      return {
        httpStatus: 500,
        errorCode: "INTERNAL_ERROR",
        message: "An internal server error occurred.",
      };
  }
}

@Catch()
export class SafeExceptionFilter implements ExceptionFilter {
  public constructor(
    @Inject(StructuredLogger)
    private readonly logger: StructuredLogger,
  ) {}

  public catch(exception: unknown, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const req = ctx.getRequest<Request>();
    const res = ctx.getResponse<Response>();
    const requestId = getRequestId(req);

    if (exception instanceof ControlPlaneHttpError) {
      this.logger.emit({
        level: exception.httpStatus >= 500 ? "error" : "warn",
        event: "http_error",
        requestId,
        status: exception.httpStatus,
        errorCode: exception.errorCode,
      });
      sendSafeErrorResponse(
        res,
        exception.httpStatus,
        exception.errorCode,
        exception.safeMessage,
        requestId,
        exception.retryAfterSeconds,
      );
      return;
    }

    if (exception instanceof HttpException) {
      const mapped = mapHttpExceptionStatus(exception.getStatus());
      this.logger.emit({
        level: mapped.httpStatus >= 500 ? "error" : "warn",
        event: "http_exception",
        requestId,
        status: mapped.httpStatus,
        errorCode: mapped.errorCode,
      });
      sendSafeErrorResponse(
        res,
        mapped.httpStatus,
        mapped.errorCode,
        mapped.message,
        requestId,
      );
      return;
    }

    if (exception instanceof URIError) {
      this.logger.emit({
        level: "warn",
        event: "invalid_uri",
        requestId,
        status: 400,
        errorCode: "INVALID_PAYLOAD",
      });
      sendSafeErrorResponse(
        res,
        400,
        "INVALID_PAYLOAD",
        "Request URI contains invalid encoding.",
        requestId,
      );
      return;
    }

    const pgCode = extractPgCode(exception);
    this.logger.emit({
      level: "error",
      event: "unhandled_error",
      requestId,
      status: 500,
      errorCode: "INTERNAL_ERROR",
      pgCode,
    });
    sendSafeErrorResponse(
      res,
      500,
      "INTERNAL_ERROR",
      "An internal server error occurred.",
      requestId,
    );
  }
}
