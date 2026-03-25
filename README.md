# 🚀 Training Project: High-Performance Backend

Репозиторий для отработки продвинутых техник разработки на Python и SQLAlchemy. В проекте реализованы механизмы оптимизации запросов, безопасности и масштабируемости.

## 🛠 Технологический стек
*   **Язык:** Python 3.10+
*   **База данных:** PostgreSQL
*   **ORM:** SQLAlchemy 2.0 (Async)
*   **Миграции:** Alembic
*   **Кеширование:** Redis
*   **Контейнеризация:** Docker & Docker Compose
*   **Безопасность:** Passlib (bcrypt), JWT, Rate Limiting

## 🌟 Ключевые фичи и оптимизации

### ⚡ Производительность (SQL Optimization)
- **Cтратегии загрузки:** Использование `joinedload` для связей Many-to-One и `selectinload` для One-to-Many/Many-to-Many, чтобы избежать проблемы N+1.
- **Индексация:** Применение **составных индексов** для ускорения фильтрации по нескольким полям.
- **Caching:** Интеграция с **Redis** для снижения нагрузки на БД при частых запросах.

### 🏗 Архитектура
- **Clean Code:** Активное использование `@abstractmethod` для базовых сервисов и `@staticmethod` для утилит.
- **Transactions:** Автоматическое управление транзакциями через context managers.
- **API Features:** Гибкая фильтрация, пагинация и ограничение частоты запросов (**Rate Limiting**).

### 🔐 Безопасность
- **Auth:** Полноценная авторизация и аутентификация.
- **Crypto:** Хеширование паролей с использованием современных алгоритмов.

## 🚀 Запуск проекта

### 1. Окружение
Создайте файл `.env` в корне проекта (используйте `.env.example` как шаблон).

### 2. Запуск через Docker
Проект полностью контейнеризирован. Сборка и запуск всех сервисов (App, Postgres, Redis, Alembic) одной командой:

```bash
git clone https://github.com/lasthero24102001/HardSkills
cd Training
pip install -r requirements.txt
docker-compose up --build
uvicorn main:app --reload

