from pydantic import BaseModel


class ReportCatalogItemOut(BaseModel):
    key: str
    name: str
    description: str


class ReportCatalogOut(BaseModel):
    reports: list[ReportCatalogItemOut]
    formats: list[str]
    notice: str
