import type { Request } from "express";

export interface AuthenticatedUser {
  id: string;
  username: string;
  email: string;
  createdAt: Date;
}
export interface AuthRequest extends Request {
  user: AuthenticatedUser;
}
