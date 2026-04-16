from fastapi import APIRouter

main_router = APIRouter()

from app.auth import auth_router
main_router.include_router(auth_router)

from app.todo import todo_router
main_router.include_router(todo_router)
