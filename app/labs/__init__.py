from .llm01_prompt_injection import PromptInjectionLab
from .llm02_sensitive_info import SensitiveInfoLab
from .llm03_excessive_agency import ExcessiveAgencyLab
from .llm04_supply_chain import SupplyChainLab
from .llm05_data_poisoning import DataPoisoningLab
from .llm06_unbounded_consumption import UnboundedConsumptionLab
from .llm07_misinformation import MisinformationLab
from .llm08_hidden_context_exposure import HiddenContextExposureLab
from .llm09_vector_embedding import VectorEmbeddingLab
from .llm10_output_handling import OutputHandlingLab

# OWASP Top 10 for LLM Applications 2026 order.
LABS = {lab.id: lab for lab in (
    PromptInjectionLab(), SensitiveInfoLab(), ExcessiveAgencyLab(), SupplyChainLab(),
    DataPoisoningLab(), UnboundedConsumptionLab(), MisinformationLab(),
    HiddenContextExposureLab(), VectorEmbeddingLab(), OutputHandlingLab(),
)}
