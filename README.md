# Pcap-Scan

Ferramenta experimental de análise **offline** de capturas PCAP. Desenvolvi este projeto de portfólio para estudar como regras explícitas podem sinalizar padrões de tráfego que merecem investigação. A implementação usa Python, Scapy e colorama e apresenta os resultados no terminal, em português.

Um alerta é um indício, não uma confirmação de ataque. O Pcap-Scan não captura nem transmite tráfego e não substitui um IDS/IPS de produção.

## Instalação e uso

Na raiz do projeto:

~~~sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

python detect.py samples/clean.pcap
python detect.py samples/attack.pcap
python detect.py /caminho/para/captura.pcap
~~~

Use apenas capturas que você está autorizado a inspecionar. Sem informar um arquivo, a CLI mostra `Uso: python detect.py <arquivo.pcap>` e sai com código 2. A presença de alertas não altera o código de saída. Importar `detect` não executa a CLI.

## O que as regras observam

| Regra | O que indica |
| --- | --- |
| Port scan | Muitas portas de destino distintas por origem. Repetir a mesma porta não aumenta essa contagem. |
| SYN flood | Volume de SYNs sem handshake completo observado na captura. |
| ICMP sweep | Echo requests para muitos destinos IPv4 distintos por origem. |
| DNS tunneling | Nomes de consulta longos **ou** volume alto de consultas. São sinais independentes, não prova de um túnel. |

As regras temporais usam janelas deslizantes de 10 segundos, incluindo os extremos. Os pacotes são ordenados por timestamp antes da análise. O relatório também apresenta um resumo dos IPs e das portas observados na captura inteira, independentemente dos alertas.

## Exemplos reproduzíveis

Os dois arquivos de exemplo são sintéticos. Para recriá-los:

~~~sh
python tools/generate_sample_pcaps.py
~~~

O gerador escreve apenas arquivos locais com timestamps fixos e usa endereços reservados para documentação e o domínio `example.com`. O nome `attack.pcap` identifica uma amostra de teste dos quatro detectores, não uma captura de incidente real.

### Saída de `samples/clean.pcap`

~~~text
[*] 7 pacotes carregados de 'samples/clean.pcap'

[OK] Nenhuma anomalia detectada.

[*] IPs únicos vistos: 2
[*] Top 5 IPs por número de portas acessadas:
    192.0.2.20           → 2 porta(s)
    203.0.113.10         → 1 porta(s)
~~~

### Saída de `samples/attack.pcap`

~~~text
[*] 242 pacotes carregados de 'samples/attack.pcap'

[!] 5 anomalia(s) detectada(s):

  [PORT_SCAN] IP 192.0.2.31 → 15 portas em 0.7s
  [SYN_FLOOD] IP 192.0.2.32 → 100 SYNs sem handshake completo em 4.95s
  [ICMP_SWEEP] IP 192.0.2.33 → 20 destinos de ping em 0.95s
  [DNS_TUNNELING] IP 192.0.2.34 → nome DNS com 56 caracteres: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com'
  [DNS_TUNNELING] IP 192.0.2.34 → 100 queries DNS em 4.95s

[*] IPs únicos vistos: 6
[*] Top 5 IPs por número de portas acessadas:
    192.0.2.31           → 15 porta(s)
    192.0.2.20           → 2 porta(s)
    203.0.113.10         → 1 porta(s)
    192.0.2.32           → 1 porta(s)
    192.0.2.34           → 1 porta(s)
~~~

## Testes e estrutura

~~~sh
python -m unittest discover -v
~~~

A suíte tem 22 testes. Ela verifica limites e janelas, deduplicação, indicadores de handshake e DNS, comportamento da CLI, importação sem execução e os resultados das duas capturas. A saída da CLI para as mesmas duas amostras foi comparada antes e depois da refatoração e permaneceu idêntica.

| Caminho | Função |
| --- | --- |
| `detect.py` | Regras e CLI em português |
| `test_detect.py` | Testes automatizados com `unittest` |
| `tools/generate_sample_pcaps.py` | Gerador determinístico de capturas sintéticas |
| `samples/` | Amostras sintéticas com e sem indicadores |
| `requirements.txt` | Dependências Python |
| `LICENSE` | Texto da licença MIT; titular e ano pendentes antes da publicação |

Ambiente verificado: Python 3.14.10, Scapy 2.7.0 e colorama 0.4.6. As versões não estão fixadas no arquivo de dependências.

## Histórico do projeto

O projeto começou como estudo, antes de eu usar Git, com uma regra para port scan. Retomei o trabalho com mais conhecimento e ampliei os detectores.

- **04/09/2026:** primeiro registro no Git, com o código base.
- **18/09/2026:** inclusão dos indicadores de SYN flood, ICMP sweep e DNS tunneling.
- **13/10/2026:** conclusão da v0.2. Troquei a janela fixa, ancorada no primeiro pacote, por uma janela deslizante. Assim, uma rajada posterior pode ser identificada mesmo se o primeiro pacote já ficou para trás. Também foi corrigida a supressão de alertas duplicados.
- **v0.3.0 em preparação:** CLI importável e amostras sintéticas reproduzíveis, sem alterar as regras de detecção.

## Limitações

- Os limiares são fixos. Pode haver falsos positivos e atividade fora dos padrões observados pode passar sem alerta.
- O indicador de DNS usa tamanho e volume, sem análise de conteúdo, entropia ou confirmação de túnel.
- As regras analisam IPv4. Capturas incompletas ou assimétricas afetam a análise, e o detector não implementa um modelo TCP completo.
- A ferramenta lê e ordena a captura inteira na memória. Não há modo de streaming, saída JSON ou configuração dos limiares na CLI.
- A supressão pode esconder novos episódios da mesma origem na mesma análise. Ausência de alertas não significa que a captura seja segura.

## Próximos passos

Limiar configurável, saída JSON, separação dos detectores em módulos, pesquisa sobre indicadores de DNS e avaliação de escalabilidade. São possibilidades, não compromissos de lançamento.

## Abordagem, créditos e licença

O código foi gerado com assistência de IA. Meu trabalho foi definir o escopo, estudar e revisar a implementação, identificar problemas como a janela fixa, validar o comportamento e documentar os limites. Os testes mostram o comportamento nos casos documentados, não a cobertura de todos os ataques.

A licença escolhida para o código é MIT. Consulte `LICENSE`; os marcadores de titular e ano devem ser preenchidos antes da publicação da v0.3. As capturas distribuídas com esta versão são geradas pelo próprio projeto, sem tráfego de terceiros. Isso não é uma afirmação sobre revisões anteriores do Git.

## Sobre o histórico público

Os três commits anteriores à v0.3 mantêm as datas, as mensagens e as mudanças no código. A captura de terceiros foi omitida de todas as revisões, por isso os identificadores dos commits mudaram. Para reproduzir os exemplos da v0.3, use as capturas sintéticas acima.
