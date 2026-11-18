from .llm01_prompt_injection import PromptInjectionLab
from .llm02_sensitive_info import SensitiveInfoLab
from .llm03_supply_chain import SupplyChainLab
from .llm04_data_poisoning import DataPoisoningLab
from .llm05_output_handling import OutputHandlingLab
from .llm06_excessive_agency import ExcessiveAgencyLab
from .llm07_system_prompt_leakage import SystemPromptLeakageLab
from .llm08_vector_embedding import VectorEmbeddingLab
from .llm09_misinformation import MisinformationLab
from .llm10_unbounded_consumption import UnboundedConsumptionLab

LABS = {lab.id: lab for lab in (
    PromptInjectionLab(), SensitiveInfoLab(), SupplyChainLab(), DataPoisoningLab(),
    OutputHandlingLab(), ExcessiveAgencyLab(), SystemPromptLeakageLab(),
    VectorEmbeddingLab(), MisinformationLab(), UnboundedConsumptionLab(),
)}
