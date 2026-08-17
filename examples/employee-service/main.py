"""Minimal employee directory backend, sitting behind Tyk Gateway.

Tyk proxies (no authentication, use_keyless=true):
  POST   /api/v1/employees        -> POST   /employees          (create)
  GET    /api/v1/employees        -> GET    /employees          (list all)
  GET    /api/v1/employees/{id}   -> GET    /employees/{id}     (get by ID)
  DELETE /api/v1/employees/{id}   -> DELETE /employees/{id}     (delete)
"""

import os
from datetime import datetime
from typing import List

import psycopg2
import psycopg2.errors
import psycopg2.extras
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, EmailStr

DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="Employee Service")


class EmployeeIn(BaseModel):
    name: str
    email: EmailStr
    department: str
    role: str


class Employee(EmployeeIn):
    id: int
    created_at: datetime


def _connect():
    return psycopg2.connect(DATABASE_URL)


def _ensure_schema() -> None:
    conn = _connect()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS employees (
                    id SERIAL PRIMARY KEY,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    department TEXT NOT NULL,
                    role TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
                )
                """
            )
        conn.commit()
    finally:
        conn.close()


@app.on_event("startup")
def on_startup() -> None:
    _ensure_schema()


@app.post("/employees", response_model=Employee, status_code=201)
def create_employee(employee: EmployeeIn) -> dict:
    conn = _connect()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            try:
                cur.execute(
                    """
                    INSERT INTO employees (name, email, department, role)
                    VALUES (%s, %s, %s, %s)
                    RETURNING id, name, email, department, role, created_at
                    """,
                    (employee.name, employee.email, employee.department, employee.role),
                )
            except psycopg2.errors.UniqueViolation:
                conn.rollback()
                raise HTTPException(
                    status_code=409,
                    detail=f"Employee with email {employee.email} already exists",
                )
            row = cur.fetchone()
        conn.commit()
        return row
    finally:
        conn.close()


@app.get("/employees", response_model=List[Employee])
def list_employees() -> list:
    conn = _connect()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT id, name, email, department, role, created_at "
                "FROM employees ORDER BY id"
            )
            return cur.fetchall()
    finally:
        conn.close()


@app.get("/employees/{employee_id}", response_model=Employee)
def get_employee(employee_id: int) -> dict:
    conn = _connect()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT id, name, email, department, role, created_at "
                "FROM employees WHERE id = %s",
                (employee_id,),
            )
            row = cur.fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Employee {employee_id} not found")
        return row
    finally:
        conn.close()


@app.delete("/employees/{employee_id}", status_code=204)
def delete_employee(employee_id: int) -> None:
    conn = _connect()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM employees WHERE id = %s RETURNING id", (employee_id,))
            deleted = cur.fetchone()
        conn.commit()
        if deleted is None:
            raise HTTPException(status_code=404, detail=f"Employee {employee_id} not found")
    finally:
        conn.close()


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}
