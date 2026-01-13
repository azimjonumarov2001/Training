import redis.asyncio as redis
import json
import logging
from fastapi import FastAPI,Depends,HTTPException,Request
from fastapi_filter.contrib.sqlalchemy import Filter
from fastapi_pagination import add_pagination,Page
from fastapi_pagination.ext.sqlalchemy import paginate
from pydantic import BaseModel,ConfigDict,Field,constr
from passlib.context import CryptContext
from sqlalchemy.orm import declarative_base,sessionmaker,selectinload,joinedload,relationship
from sqlalchemy.ext.asyncio import AsyncSession,create_async_engine
from jose import jwt,JWTError
from typing import List,Optional,Any
from sqlalchemy import Column,Integer,String,DateTime,ForeignKey,Index
from datetime import datetime,timedelta
from sqlalchemy import select,delete
from abc import ABC,abstractmethod
from fastapi_limiter import FastAPILimiter
from fastapi_limiter.depends import RateLimiter
from fastapi.security import OAuth2PasswordRequestForm,OAuth2PasswordBearer
from contextlib import asynccontextmanager
from config import settings


REDIS_TIME=60
engine=create_async_engine(settings.DATABASE_URL,echo=True)
async_factory = sessionmaker(bind=engine,expire_on_commit=False,class_=AsyncSession)
Base = declarative_base()
pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/users/login")
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Запуск приложения: инициализация ресурсов...")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    logger.info("Таблицы базы данных проверены/созданы")

    yield



# 3. Dependency Injection: получение Redis в эндпоинтах
async def get_redis(request: Request):
    # Берем уже созданное соединение из lifespan
    return request.app.state.redis

app = FastAPI(lifespan=lifespan)
add_pagination(app)

class Utils:
    @staticmethod
    def password_hash(password:str):
        return pwd_context.hash(password)
    @staticmethod
    def verify_password(plain_password:str,hashed_password:str):
        return pwd_context.verify(plain_password, hashed_password)
async def get_db():
   async with async_factory() as db:
     try:
        yield db
     except:
        await db.rollbacприk()
        raise
     finally:
        await db.close()

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    username=Column(String,nullable=False)
    email = Column(String(255), unique=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role=Column(String,default="user")
    projects = relationship("Project", back_populates="owner")
    tasks = relationship("Task", back_populates="assignee")
    refresh_tokens = relationship("RefreshTokenDB", back_populates="user")
    __table_args__ = (Index('idx_email_role_username','role','email','username'),)
class Project(Base):
    __tablename__ = "projects"

    id = Column(Integer, primary_key=True)
    title = Column(String(255), nullable=False)

    owner_id = Column(Integer, ForeignKey("users.id"))

    owner = relationship("User", back_populates="projects")
    tasks = relationship("Task", back_populates="project")
    __table_args__ = (Index('idx_title_owner_id','title','owner_id'),)
class Task(Base):
    __tablename__ = "tasks"

    id = Column(Integer, primary_key=True)
    title = Column(String(255), nullable=False)
    status = Column(String(50), default="pending")

    project_id = Column(Integer, ForeignKey("projects.id"))
    assignee_id = Column(Integer, ForeignKey("users.id"))

    project = relationship("Project", back_populates="tasks")
    assignee = relationship("User", back_populates="tasks")
    __table_args__ = (Index('idx_title_project_id_assignee_id','title','project_id','assignee_id'),)
class RefreshTokenDB(Base):
    __tablename__ = "refresh_tokens"

    id = Column(Integer, primary_key=True)
    token = Column(String, unique=True, nullable=False)

    user_id = Column(Integer, ForeignKey("users.id"))
    expires_at = Column(DateTime, nullable=False)

    user = relationship("User", back_populates="refresh_tokens")
class CreateUser(BaseModel):
    username:str
    email:str
    password:str=constr(min_length=6,max_length=20)
    role:str='user'
class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str='Bearer'
class RefreshToken(BaseModel):
    refresh_token:str
class CreateProject(BaseModel):
    title:str
class CreateTask(BaseModel):
    title:str
    status:str='pending'
    project_id:int
    assignee_id:int
class CreateRefreshTokenDB(BaseModel):
    token:str
    user_id:int
    expires_at:Optional[datetime]=None
class RefreshTokenDBOut(BaseModel):
    id:int
    token:str
    expires_at:Optional[datetime]=None

    model_config = ConfigDict(from_attributes=True)

class TaskOut(BaseModel):
    id:int
    title:str
    status:str

    model_config = ConfigDict(from_attributes=True)

class ProjectOut(BaseModel):
    id:int
    title:str
    tasks:List[TaskOut]=Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)

class UserOut(BaseModel):
    id:int
    username:str
    email:str
    role:str
    projects:List[ProjectOut]=Field(default_factory=list)
    tasks:List[TaskOut]=Field(default_factory=list)
    refresh_tokens:List[RefreshTokenDBOut]=Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)
class UserSimpleOut(BaseModel):
    id:int
    username:str
    email:str

    model_config = ConfigDict(from_attributes=True)
class UpdateUser(BaseModel):
    username:Optional[str]=None
    password:Optional[str]=None
    email:Optional[str]=None

    model_config = ConfigDict(from_attributes=True)
class UpdateProject(BaseModel):
    title:Optional[str]=None

    model_config = ConfigDict(from_attributes=True)
class UpdateTask(BaseModel):
    title:Optional[str]=None
    status:Optional[str]=None

    model_config = ConfigDict(from_attributes=True)

class BaseUserPolicy(ABC):
    def __init__(self, current_user: User):
        self.current_user = current_user
    @abstractmethod
    def can_read(self,user:User):
        pass
    @abstractmethod
    def can_update(self,user:User):
        pass
    @abstractmethod
    def can_delete(self,user:User):
        pass
class BaseProjectPolicy(ABC):
    def __init__(self, user: User):
        self.user = user
    @abstractmethod
    def can_read(self,project:Project):
        pass
    @abstractmethod
    def can_create(self):
        pass
    @abstractmethod
    def can_update(self,project:Project):
        pass
    @abstractmethod
    def can_delete(self,project:Project):
        pass
class ProjectPolicy(BaseProjectPolicy):
    def can_read(self,project:Project):
        return self.user.role =='admin' or project.owner_id == self.user.id
    def can_create(self):
        return self.user.role in ['admin', 'user']
    def can_update(self,project:Project):
        return self.user.role=='admin'
    def can_delete(self,project:Project):
        return self.user.role =='admin'
class BaseTaskPolicy(ABC):
    def __init__(self, user: User):
        self.user = user
    @abstractmethod
    def can_read(self,task:Task):
        pass
    @abstractmethod
    def can_create(self,project:Project):
        pass
    @abstractmethod
    def can_update(self,task:Task):
        pass
    @abstractmethod
    def can_delete(self,task:Task):
        pass
class TaskPolicy(BaseTaskPolicy):
    def can_read(self,task:Task):
        return self.user.role =='admin' or task.assignee_id == self.user.id
    def can_create(self,project:Project):
        return self.user.role =='admin' or project.owner_id == self.user.id
    def can_update(self,task:Task):
        return self.user.role =='admin'
    def can_delete(self,task:Task):
        return self.user.role =='admin'
class UserPolicy(BaseUserPolicy):
    def can_read(self,user:User):
        return self.current_user.role == 'admin' or self.current_user.id == user.id
    def can_update(self,user:User):
        return self.current_user.role == 'admin' or self.current_user.id == user.id
    def can_delete(self,user:User):
        return self.current_user.role == 'admin'


def create_access_token(user_id:int,role:str):
    payload={'sub': str(user_id),'role':role,'type':'access','exp':datetime.utcnow()+timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)}
    return jwt.encode(payload,settings.SECRET_KEY,algorithm=settings.ALGORITHM)
def create_refresh_token(user_id:int,role:str):
    payload={'sub':str(user_id),'role':role,'type':'refresh','exp':datetime.utcnow()+timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)}
    return jwt.encode(payload,settings.SECRET_KEY,algorithm=settings.ALGORITHM)
async def save_refresh_token(db:AsyncSession,user_id:int,refresh_token:str):
    await db.execute(delete(RefreshTokenDB).where(RefreshTokenDB.user_id == user_id))
    hashed_refresh=Utils.password_hash(refresh_token)
    db_token=RefreshTokenDB(token=hashed_refresh,user_id=user_id,expires_at=datetime.utcnow()+timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS))
    db.add(db_token)
    await db.commit()
    await db.refresh(db_token)
    return db_token
async def delete_refresh_token(db:AsyncSession,user_id:int,refresh_token:str):
    result=await db.execute(select(RefreshTokenDB).where(RefreshTokenDB.user_id == user_id))
    user=result.scalars().first()
    if not user or not Utils.verify_password(refresh_token,user.token):
        raise HTTPException(status_code=404,detail="refresh_token not found")
    await db.delete(user)
    await db.commit()
    return user
async def validate_refresh_token(db:AsyncSession,user_id:int,refresh_token:str):
    result=await db.execute(select(RefreshTokenDB).where(RefreshTokenDB.user_id == user_id,RefreshTokenDB.expires_at>datetime.utcnow()))
    user=result.scalars().first()
    if not user or not Utils.verify_password(refresh_token,user.token):
        raise HTTPException(status_code=404,detail="refresh_token not found")
    return user
def decode_token(token:str):
    try:
        payload = jwt.decode(token,settings.SECRET_KEY,algorithms=[settings.ALGORITHM])
        if not 'sub' in payload:
            raise HTTPException(status_code=404,detail="token not found")
        return payload
    except JWTError:
        raise HTTPException(status_code=404,detail="token not found")
async def get_current_user(token:str=Depends(oauth2_scheme),db:AsyncSession=Depends(get_db)):
    try:
        payload = decode_token(token)
        user_id=int(payload.get('sub'))
        if not user_id:
            raise HTTPException(status_code=404,detail="token not found")
        if payload['type'] != 'access':
            raise HTTPException(status_code=404,detail="token not found")
        result=await db.execute(select(User).where(User.id == user_id))
        user=result.scalars().first()
        if not user:
            raise HTTPException(status_code=404,detail="token not found")
        return user
    except JWTError:
        raise HTTPException(status_code=404,detail="token not found")
async def require_admin(current_user:User=Depends(get_current_user)):
    if current_user.role != 'admin':
        raise HTTPException(status_code=403,detail="not admin")
    return current_user
class BaseService(ABC):
    @abstractmethod
    async def get(self):
        pass
    @abstractmethod
    async def get_id(self,obj_id:int):
        pass
    @abstractmethod
    async def update(self,obj_id:int,obj_in:Any):
        pass
    @abstractmethod
    async def delete(self,obj_id:int):
        pass
class CreateService(ABC):
    @abstractmethod
    async def create(self,obj_in:Any):
        pass
class AuthService:
    def __init__(self,db:AsyncSession):
        self.db=db
    async def register_user(self,username:str,password:str,email:str):
        logger.info(f"register user {username},email {email}")
        result=await self.db.execute(select(User).where(User.username == username))
        user=result.scalars().first()
        if user:
            logger.warning(f"username {username} already exists")
            raise HTTPException(status_code=409,detail="Username already exists")
        result1=await self.db.execute(select(User).where(User.email == email))
        user1=result1.scalars().first()
        if user1:
            logger.warning(f"email {email} already exists")
            raise HTTPException(status_code=409,detail="Email already exists")
        hashed_password=Utils.password_hash(password)
        new_user=User(username=username,email=email,hashed_password=hashed_password,role='user')
        self.db.add(new_user)
        await self.db.commit()
        await self.db.refresh(new_user)
        logger.info(f"register user {username},email {email}")
        return new_user
    async def login_user(self,username:str,password:str):
        result=await self.db.execute(select(User).where(User.username == username))
        user=result.scalars().first()
        if not user or not Utils.verify_password(password,user.hashed_password):
            logger.warning(f"Попытка пользователя авторизоваться:{username}")
            raise HTTPException(status_code=401,detail="wrong password")
        return user
class UserFilter(Filter):
    username__ilike:Optional[str]=None
    email__ilike:Optional[str]=None
    class Constants(Filter.Constants):
        model=User
class UserService(BaseService):
    def __init__(self,db:AsyncSession,redis_conn,policy:BaseUserPolicy):
        self.db=db
        self.redis=redis_conn
        self.policy=policy
    async def get(self,user_filter:UserFilter):
        result=select(User).options(selectinload(User.projects),selectinload(User.tasks),selectinload(User.refresh_tokens))
        user1=user_filter.filter(result)
        return await paginate(self.db,user1)
    async def get_id(self,user_id:int):
        logger.info(f"Получение пользователя в кэш:{user_id}")
        cache_key=f'user:{user_id}'
        cache_user=await self.redis.get(cache_key)
        if cache_user:
            return json.loads(cache_user)
        logger.info(f'Получение пользователя из БД:{user_id}')
        result=await self.db.execute(select(User).options(selectinload(User.projects),selectinload(User.tasks),selectinload(User.refresh_tokens)).where(User.id == user_id))
        user=result.scalars().first()
        if not user:
            logger.warning(f'Пользователь не найден:{user_id}')
            raise HTTPException(status_code=404,detail="user not found")
        if not self.policy.can_read(user):
            raise HTTPException(status_code=403, detail="not authorized")
        user_data = UserOut.model_validate(user).model_dump_json()
        await self.redis.set(cache_key,json.dumps(user_data),ex=REDIS_TIME)
        logger.info(f'Пользователь сохранён в кэш:{user_id}')
        return user_data
    async def update(self,user_id:int,obj_in:UpdateUser):
        result=await self.db.execute(select(User).where(User.id == user_id))
        user2=result.scalars().first()
        if not user2:
            raise HTTPException(status_code=404,detail="user not found")
        if not self.policy.can_update(user2):
            raise HTTPException(status_code=403, detail="Forbidden")
        if obj_in.username is not None:
            user2.username=obj_in.username
        if obj_in.email is not None:
            user2.email=obj_in.email
        if obj_in.password is not None:
            user2.hashed_password=Utils.password_hash(obj_in.password)
        await self.db.commit()
        await self.db.refresh(user2)
        await self.redis.delete(f'user:{user_id}')
        return user2
    async def delete(self,user_id:int):
        result=await self.db.execute(select(User).where(User.id == user_id))
        user3=result.scalars().first()
        if not user3:
            raise HTTPException(status_code=404,detail="user not found")
        if not self.policy.can_delete(user3):
            raise HTTPException(status_code=403, detail="not authorized")
        await self.db.delete(user3)
        await self.db.commit()
        await self.redis.delete(f'user:{user_id}')
        return user3
class ProjectFilter(Filter):
    title__ilike:Optional[str]=None
    owner_id__eq:Optional[int]=None
    class Constants(Filter.Constants):
        model=Project
class ProjectService(BaseService,CreateService):
    def __init__(self,db:AsyncSession,redis_conn,policy:ProjectPolicy):
        self.db=db
        self.redis=redis_conn
        self.policy=policy
    async def get(self,project_filter:ProjectFilter):
        result=select(Project).options(joinedload(Project.owner),selectinload(Project.tasks))
        project1=project_filter.filter(result)
        return await paginate(self.db,project1)
    async def get_id(self,project_id:int):
        cache_key=f'project:{project_id}'
        cache_project=await self.redis.get(cache_key)
        if cache_project:
            project_dict=json.loads(cache_project)
            return project_dict

        result=await self.db.execute(select(Project).options(selectinload(Project.tasks)).where(Project.id == project_id))
        project=result.scalars().first()
        if not project:
            raise HTTPException(status_code=404,detail="project not found")
        if not self.policy.can_read(project):
            raise HTTPException(status_code=403, detail="not authorized")
        project_data = ProjectOut.model_validate(project).model_dump_json()
        await self.redis.set(cache_key,json.dumps(project_data),ex=REDIS_TIME)
        return project_data
    async def create(self,project:CreateProject):
        result=await self.db.execute(select(Project).where(Project.title==project.title))
        project1=result.scalars().first()
        if project1:
            raise HTTPException(status_code=400, detail="Project with this title already exists")
        if not self.policy.can_create():
            raise HTTPException(status_code=403, detail="not authorized")
        new_project=Project(title=project.title,owner_id=self.policy.user.id)
        self.db.add(new_project)
        await self.db.commit()
        await self.db.refresh(new_project)
        return new_project
    async def update(self,project_id:int,obj_in:UpdateProject):
        result=await self.db.execute(select(Project).where(Project.id == project_id))
        project=result.scalars().first()
        if not project:
            raise HTTPException(status_code=404,detail="project not found")
        if not self.policy.can_update(project):
            raise HTTPException(status_code=403, detail="not authorized")
        if obj_in.title is not None:
            project.title=obj_in.title
        await self.db.commit()
        await self.db.refresh(project)
        await self.redis.delete(f'project:{project_id}')
        await self.redis.delete(f'owner:{project.owner_id}')
        return project
    async def delete(self,project_id:int):
        result=await self.db.execute(select(Project).where(Project.id == project_id))
        project=result.scalars().first()
        if not project:
            raise HTTPException(status_code=404,detail="project not found")
        if not self.policy.can_delete(project):
            raise HTTPException(status_code=403, detail="not authorized")
        await self.db.delete(project)
        await self.db.commit()
        await self.redis.delete(f'project:{project_id}')
        return project
class TaskFilter(Filter):
    title__ilike:Optional[str]=None
    class Constants(Filter.Constants):
        model=Task
class TaskService(BaseService,CreateService):
    def __init__(self,db:AsyncSession,redis_conn,policy:TaskPolicy):
        self.db=db
        self.redis=redis_conn
        self.policy=policy
    async def get(self,task_filter:TaskFilter):
        result=select(Task).options(joinedload(Task.project),joinedload(Task.assignee))
        task=task_filter.filter(result)
        return await paginate(self.db,task)
    async def get_id(self,task_id:int):
        cache_key=f'task:{task_id}'
        cache_task=await self.redis.get(cache_key)
        if cache_task:
            task_dict=json.loads(cache_task)
            return task_dict
        result=await self.db.execute(select(Task).where(Task.id == task_id))
        task=result.scalars().first()
        if not task:
            raise HTTPException(status_code=404,detail="task not found")
        if not self.policy.can_read(task):
            raise HTTPException(status_code=403, detail="not authorized")
        task_data = TaskOut.model_validate(task).model_dump_json()
        await self.redis.set(cache_key,json.dumps(task_data),ex=REDIS_TIME)
        return task_data
    async def create(self,task:CreateTask):
        result=await self.db.execute(select(Task).where(Task.title == task.title))
        task1=result.scalars().first()
        if task1:
            raise HTTPException(status_code=400, detail="Task with this title already exists")
        result3=await self.db.execute(select(User).where(User.id == task.assignee_id))
        owner=result3.scalars().first()
        if not owner:
            raise HTTPException(status_code=404, detail="owner not found")
        result1=await self.db.execute(select(Project).where(Project.id==task.project_id))
        project2=result1.scalars().first()
        if not project2:
            raise HTTPException(status_code=404, detail="Project not found")
        if not self.policy.can_create(project2):
            raise HTTPException(status_code=403, detail="not authorized")
        new_task=Task(title=task.title,project_id=task.project_id,assignee_id=task.assignee_id or self.policy.user.id)
        self.db.add(new_task)
        await self.db.commit()
        await self.db.refresh(new_task)
        return new_task
    async def update(self,task_id:int,obj_in:UpdateTask):
        result=await self.db.execute(select(Task).where(Task.id == task_id))
        task2=result.scalars().first()
        if not task2:
            raise HTTPException(status_code=404,detail="task not found")
        if not self.policy.can_update(task2):
            raise HTTPException(status_code=403, detail="not authorized")
        if obj_in.title is not None:
            task2.title=obj_in.title
        await self.db.commit()
        await self.db.refresh(task2)
        await self.redis.delete(f'task:{task_id}')
        await self.redis.delete(f'project:{task2.project_id}')
        return task2
    async def delete(self,task_id:int):
        result=await self.db.execute(select(Task).where(Task.id == task_id))
        task=result.scalars().first()
        if not task:
            raise HTTPException(status_code=404,detail="task not found")
        if not self.policy.can_delete(task):
            raise HTTPException(status_code=403, detail="not authorized")
        await self.db.delete(task)
        await self.db.commit()
        await self.redis.delete(f'task:{task_id}')
        return task
@app.post('/users/register',response_model=UserSimpleOut)
async def register(user:CreateUser,db:AsyncSession=Depends(get_db)):
    auth=AuthService(db)
    new_user=await auth.register_user(username=user.username,password=user.password,email=user.email)
    return new_user
@app.post('/users/login',response_model=TokenResponse)
async def login(form_data:OAuth2PasswordRequestForm=Depends(),db:AsyncSession=Depends(get_db)):
    auth=AuthService(db)
    user=await auth.login_user(username=form_data.username,password=form_data.password)
    access_token=create_access_token(user_id=user.id,role=user.role)
    refresh_token=create_refresh_token(user_id=user.id,role=user.role)
    await save_refresh_token(db,user_id=user.id,refresh_token=refresh_token)
    return TokenResponse(access_token=access_token,refresh_token=refresh_token,token_type="Bearer")
@app.post('/users/refresh',response_model=TokenResponse)
async def refresh(data:RefreshToken,db:AsyncSession=Depends(get_db)):
    try:
        payload=jwt.decode(data.refresh_token,settings.SECRET_KEY,algorithms=[settings.ALGORITHM])
        user_id=int(payload.get("sub"))
        if not user_id:
            raise HTTPException(status_code=400,detail="invalid token")
        if payload["type"] != "refresh":
            raise HTTPException(status_code=400,detail="invalid token")
    except JWTError:
       raise HTTPException(status_code=400, detail="invalid token")
    result=await db.execute(select(User).where(User.id == user_id))
    user=result.scalars().first()
    if not user:
        raise HTTPException(status_code=404,detail="user not found")
    await validate_refresh_token(db,user_id=user.id,refresh_token=data.refresh_token)
    await delete_refresh_token(db,user_id=user.id,refresh_token=data.refresh_token)
    new_access=create_access_token(user_id=user.id,role=user.role)
    new_refresh=create_refresh_token(user_id=user.id,role=user.role)
    await save_refresh_token(db,user_id=user.id,refresh_token=new_refresh)
    return TokenResponse(access_token=new_access,refresh_token=new_refresh,token_type="Bearer")
@app.post('/users/logout')
async def logout(data:RefreshToken,db:AsyncSession=Depends(get_db)):
    try:
        payload=jwt.decode(data.refresh_token,settings.SECRET_KEY,algorithms=[settings.ALGORITHM])
        user_id=int(payload.get("sub"))
        if not user_id:
            raise HTTPException(status_code=400,detail="invalid token")
    except JWTError:
        raise HTTPException(status_code=400, detail="invalid token")
    await delete_refresh_token(db,user_id,data.refresh_token)
    await db.commit()
    return {'message':'Successfully logged out'}
@app.get('/me',response_model=UserOut)
async def me(current_user:User = Depends(get_current_user)):
    return current_user
@app.get('/users',response_model=Page[UserOut])
async def read_users(db:AsyncSession=Depends(get_db),redis_conn=Depends(get_redis),user_filter:UserFilter=Depends(),current_user:User=Depends(get_current_user)):
    policy=UserPolicy(current_user)
    service=UserService(db,redis_conn=redis_conn,policy=policy)
    read_users1=await service.get(user_filter)
    return read_users1
@app.get('/users/{user_id}',response_model=UserOut)
async def read_user(user_id:int,redis_conn=Depends(get_redis),db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    policy=UserPolicy(current_user)
    service=UserService(db,redis_conn=redis_conn,policy=policy)
    read_user1=await service.get_id(user_id)
    return read_user1
@app.put('/users/{user_id}',response_model=UserOut)
async def update_user(user_id:int,user_update:UpdateUser,redis_conn=Depends(get_redis),db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    policy=UserPolicy(current_user)
    service=UserService(db,redis_conn=redis_conn,policy=policy)
    new_user=await service.update(user_id,user_update)
    return new_user
@app.delete('/users/{user_id}',response_model=UserOut)
async def delete_users(user_id:int,redis_conn=Depends(get_redis),db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    policy=UserPolicy(current_user)
    service=UserService(db,redis_conn=redis_conn,policy=policy)
    delete_user=await service.delete(user_id)
    return delete_user
@app.get('/projects',response_model=Page[ProjectOut])
async def read_projects(db:AsyncSession=Depends(get_db),redis_conn=Depends(get_redis),current_user:User=Depends(get_current_user),project_filter:ProjectFilter=Depends()):
    policy=ProjectPolicy(current_user)
    service=ProjectService(db,redis_conn=redis_conn,policy=policy)
    user=await service.get(project_filter)
    return user
@app.get('/projects/{project_id}',response_model=ProjectOut)
async def read_project(project_id:int,redis_conn=Depends(get_redis),db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    policy=ProjectPolicy(current_user)
    service=ProjectService(db,redis_conn=redis_conn,policy=policy)
    get_user=await service.get_id(project_id)
    return get_user
@app.post('/projects',response_model=ProjectOut)
async def create_project(project:CreateProject,redis_conn=Depends(get_redis),db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    policy=ProjectPolicy(current_user)
    service=ProjectService(db,redis_conn=redis_conn,policy=policy)
    new_project1=await service.create(project)
    return new_project1
@app.put('/projects/{project_id}',response_model=ProjectOut)
async def update_project(project_id:int,project_update:UpdateProject,redis_conn=Depends(get_redis),db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    policy=ProjectPolicy(current_user)
    service=ProjectService(db,redis_conn=redis_conn,policy=policy)
    update_project1=await service.update(project_id,project_update)
    return update_project1
@app.delete('/projects/{project_id}',response_model=ProjectOut)
async def delete_projects(project_id:int,redis_conn=Depends(get_redis),db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    policy=ProjectPolicy(current_user)
    service=ProjectService(db,redis_conn=redis_conn,policy=policy)
    delete_project=await service.delete(project_id)
    return delete_project


